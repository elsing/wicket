package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/wicket-vpn/wicket/internal/db"
	"github.com/wicket-vpn/wicket/internal/wireguard"
)

// Reconciler periodically compares the database state against the live
// WireGuard interface and reconciles any differences. It:
//
//   - Marks expired sessions in the DB
//   - Removes peers whose sessions have expired or been revoked
//   - Re-adds peers whose sessions are active but missing from WireGuard
//     (e.g. after a container restart)
//   - Samples per-peer metrics into metric_snapshots
//   - Prunes old metric rows beyond the retention window
// AgentPusher is the interface for pushing peer changes to remote agents.
type AgentPusher interface {
	SendPeerAdd(agentIDs []string, peer interface{})
	SendPeerRemove(agentIDs []string, publicKey, deviceID string)
	ConnectedIDs() []string
}

// AgentPeer mirrors agent.PeerConfig — defined here to avoid import cycles.
type AgentPeer struct {
	PublicKey  string    `json:"public_key"`
	AssignedIP string    `json:"assigned_ip"`
	AllowedIPs []string  `json:"allowed_ips"`
	ExcludedIPs []string `json:"excluded_ips,omitempty"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
}

type Reconciler struct {
	db       *db.DB
	peers    *wireguard.LocalPeerManager
	svc      *Service
	agentHub AgentPusher
	log      *zap.Logger
	retain   time.Duration
	trigger  chan struct{}

	mu      sync.Mutex
	passMu  sync.Mutex // ensures only one pass runs at a time
	lastRun time.Time
}

// NewReconciler creates a Reconciler.
func NewReconciler(database *db.DB, peers *wireguard.LocalPeerManager, svc *Service, retainMetrics time.Duration, log *zap.Logger) *Reconciler {
	return &Reconciler{
		trigger: make(chan struct{}, 1),
		db:     database,
		peers:  peers,
		svc:    svc,
		log:    log,
		retain: retainMetrics,
	}
}

// SetAgentHub wires the agent hub into the reconciler after construction.
func (r *Reconciler) SetAgentHub(hub AgentPusher) {
	r.agentHub = hub
}

// LastRun returns the time the most recent reconcile pass completed.
func (r *Reconciler) LastRun() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastRun
}

// Run starts the reconciliation loop, ticking at interval until ctx is cancelled.
// An initial pass runs immediately on startup to restore peer state after restarts.
// Trigger schedules an immediate reconcile pass (e.g. after a session is created/revoked).
// Non-blocking: if a pass is already queued, this is a no-op.
func (r *Reconciler) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

func (r *Reconciler) Run(ctx context.Context, interval time.Duration) {
	r.log.Info("reconciler started", zap.Duration("interval", interval))

	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Second):
	}

	r.pass()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			r.log.Info("reconciler stopped")
			return
		case <-r.trigger:
			r.pass()
		case <-ticker.C:
			r.pass()
		}
	}
}

// pass executes one full reconciliation cycle.
// Recovers from panics so a bug in peer management never crashes the server.
func (r *Reconciler) pass() {
	// Prevent concurrent passes from fighting over the write connection.
	r.passMu.Lock()
	defer r.passMu.Unlock()

	defer func() {
		if rec := recover(); rec != nil {
			r.log.Error("reconciler: panic recovered — server remains running",
				zap.Any("panic", rec),
			)
		}
	}()

	start := time.Now()
	ctx := context.Background()

	r.markExpiredSessions(ctx)
	r.removeExpiredPeers(ctx)
	r.restoreAlwaysConnectedSessions(ctx)
	r.ensureActivePeers(ctx)
	r.applyForwardACL(ctx)
	r.sampleMetrics(ctx)
	r.pruneMetrics(ctx)

	r.mu.Lock()
	r.lastRun = time.Now()
	r.mu.Unlock()

	r.log.Debug("reconciler pass complete", zap.Duration("duration", time.Since(start)))
}

// markExpiredSessions updates the DB status of sessions past their expiry time.
func (r *Reconciler) markExpiredSessions(ctx context.Context) {
	n, err := r.db.MarkExpiredSessions(ctx)
	if err != nil {
		r.log.Error("reconciler: marking expired sessions", zap.Error(err))
		return
	}
	if n > 0 {
		r.log.Info("reconciler: marked sessions as expired", zap.Int64("count", n))
	}
}

// removeExpiredPeers removes WireGuard peers whose sessions have expired or been revoked.
func (r *Reconciler) removeExpiredPeers(ctx context.Context) {
	// Find devices that are approved+active but have no valid active session —
	// these peers should not be in WireGuard.
	rows, err := r.db.SQL().QueryContext(ctx, `
		SELECT DISTINCT d.id, d.public_key, d.name, u.email
		FROM devices d
		JOIN users u ON u.id = d.user_id
		WHERE d.is_approved = TRUE
		  AND d.is_active = TRUE
		  AND (u.is_active = FALSE OR (
		      d.always_connected = FALSE
		      AND NOT EXISTS (
		          SELECT 1 FROM sessions s
		          WHERE s.device_id = d.id
		            AND s.status = 'active'
		            AND s.expires_at > $1
		      )))
	`, time.Now().UTC())
	if err != nil {
		r.log.Error("reconciler: querying peers to remove", zap.Error(err))
		return
	}
	defer rows.Close()

	type peerRow struct {
		deviceID  string
		publicKey string
		name      string
		email     string
	}

	var toRemove []peerRow
	for rows.Next() {
		var p peerRow
		if err := rows.Scan(&p.deviceID, &p.publicKey, &p.name, &p.email); err != nil {
			r.log.Error("reconciler: scanning peer row", zap.Error(err))
			continue
		}
		toRemove = append(toRemove, p)
	}
	if err := rows.Err(); err != nil {
		r.log.Error("reconciler: iterating peer rows", zap.Error(err))
	}

	// Build set of keys currently in WireGuard so we only remove what's actually there.
	currentPeers, _ := r.peers.ListPeers()
	inWG := make(map[string]bool, len(currentPeers))
	for _, k := range currentPeers {
		inWG[k] = true
	}

	for _, p := range toRemove {
		if !inWG[p.publicKey] {
			// Not in WireGuard — nothing to remove.
			continue
		}
		if err := r.peers.RemovePeer(p.publicKey); err != nil {
			r.log.Error("reconciler: removing peer",
				zap.String("device", p.name),
				zap.String("user", p.email),
				zap.Error(err),
			)
			continue
		}

		r.log.Info("reconciler: removed peer (session expired/revoked)",
			zap.String("device", p.name),
			zap.String("user", p.email),
		)

		_ = r.db.WriteAuditLog(ctx, &db.AuditLog{
			DeviceID: sql.NullString{String: p.deviceID, Valid: true},
			Event:    db.AuditEventPeerRemoved,
			Metadata: db.AuditMeta("reason", "session_expired_or_revoked"),
		})

		r.svc.emit(Event{Type: EventPeerRemoved, DeviceID: p.deviceID})

		// Push removal to remote agents assigned to this device's group.
		if r.agentHub != nil {
			if dev, err := r.db.GetDeviceByID(ctx, p.deviceID); err == nil {
				if agentIDs := r.getGroupAgentIDs(ctx, dev.GroupID); len(agentIDs) > 0 {
					r.agentHub.SendPeerRemove(agentIDs, p.publicKey, p.deviceID)
					continue // agent handles WireGuard; skip local remove
				}
			}
		}
		// Local WireGuard remove for non-agent groups
		if err := r.peers.RemovePeer(p.publicKey); err != nil {
			r.log.Warn("reconciler: removing expired peer from local WG",
				zap.String("device", p.deviceID),
				zap.Error(err),
			)
		}
	}
}

// restoreAlwaysConnectedSessions ensures always-connected devices always have
// a valid active session. Called on every reconciler pass so recovery after
// reboots, revocations, or expiry is automatic within one interval.
func (r *Reconciler) restoreAlwaysConnectedSessions(ctx context.Context) {
	devices, err := r.db.ListAlwaysConnectedDevices(ctx)
	if err != nil {
		r.log.Error("reconciler: listing always-connected devices", zap.Error(err))
		return
	}

	for _, dev := range devices {
		if !dev.IsApproved || !dev.IsActive {
			continue
		}

		// Check for a valid active session (not expired).
		existing, err := r.db.GetActiveSessionForDevice(ctx, dev.ID)
		if err == nil && existing != nil {
			continue // healthy, nothing to do
		}

		// No valid session — clean up any stale 'active' rows that would block
		// INSERT (the partial unique index only allows one active row per device).
		if _, err := r.db.SQL().ExecContext(ctx, `
			UPDATE sessions SET status = 'expired'
			WHERE device_id = $1 AND status = 'active'
		`, dev.ID); err != nil {
			r.log.Warn("reconciler: clearing stale session for always-connected device",
				zap.String("device", dev.Name), zap.Error(err))
			continue
		}

		// Now safe to create a fresh session.
		if _, err := r.svc.ActivateSession(ctx, dev.ID, dev.UserID, "system"); err != nil {
			r.log.Warn("reconciler: restoring always-connected session",
				zap.String("device", dev.Name), zap.Error(err))
		} else {
			r.log.Info("reconciler: restored always-connected session",
				zap.String("device", dev.Name))
		}
	}
}

// ensureActivePeers adds any peers that have valid sessions but are missing
// from the WireGuard interface (e.g. after a restart).
func (r *Reconciler) ensureActivePeers(ctx context.Context) {
	// Get all currently configured peer public keys from WireGuard.
	presentKeys, err := r.peers.ListPeers()
	if err != nil {
		r.log.Error("reconciler: listing WireGuard peers", zap.Error(err))
		return
	}

	inWG := make(map[string]bool, len(presentKeys))
	for _, k := range presentKeys {
		inWG[k] = true
	}

	// Find devices with active sessions.
	rows, err := r.db.SQL().QueryContext(ctx, `
		SELECT d.id, d.public_key, d.assigned_ip, d.name, u.email,
		       (SELECT s.expires_at FROM sessions s
		        WHERE s.device_id = d.id AND s.status = 'active'
		        AND s.expires_at > NOW() ORDER BY s.expires_at DESC LIMIT 1) AS expires_at
		FROM devices d
		JOIN users u ON u.id = d.user_id
		WHERE d.is_approved = TRUE
		  AND d.is_active = TRUE
		  AND u.is_active = TRUE
		  AND EXISTS (
		      SELECT 1 FROM sessions s
		      WHERE s.device_id = d.id
		        AND s.status = 'active'
		        AND s.expires_at > $1
		  )
	`, time.Now().UTC())
	if err != nil {
		r.log.Error("reconciler: querying active peers", zap.Error(err))
		return
	}
	defer rows.Close()

	for rows.Next() {
		var (
			deviceID, publicKey, assignedIP string
			name, email                     string
			expiresAt                       time.Time
		)
		if err := rows.Scan(&deviceID, &publicKey, &assignedIP, &name, &email, &expiresAt); err != nil {
			r.log.Error("reconciler: scanning active peer row", zap.Error(err))
			continue
		}

		dev, devErr := r.db.GetDeviceByID(ctx, deviceID)

		// Push to remote agents first — agent-managed groups never appear in local WireGuard.
		if r.agentHub != nil && devErr == nil {
			if agentIDs := r.getGroupAgentIDs(ctx, dev.GroupID); len(agentIDs) > 0 {
				routes, _ := r.db.ListRoutesForDevice(ctx, deviceID)
				allowedIPs, excludedIPs := db.SplitRouteCIDRs(routes)
				r.agentHub.SendPeerAdd(agentIDs, AgentPeer{
					PublicKey:   publicKey,
					AssignedIP:  assignedIP + "/32",
					AllowedIPs:  allowedIPs,
					ExcludedIPs: excludedIPs,
					DeviceID:   deviceID,
					DeviceName: dev.Name,
					ExpiresAt:  expiresAt,
				})
				continue // agent manages WireGuard for this group
			}
		}

		// Local WireGuard management for non-agent groups.
		if inWG[publicKey] {
			continue // already present
		}

		peerCfg, err := r.buildPeerConfig(ctx, deviceID, publicKey, assignedIP)
		if err != nil {
			r.log.Error("reconciler: building peer config",
				zap.String("device", name),
				zap.Error(err),
			)
			continue
		}

		if err := r.peers.AddPeer(*peerCfg); err != nil {
			r.log.Error("reconciler: re-adding missing peer",
				zap.String("device", name),
				zap.String("user", email),
				zap.Error(err),
			)
			continue
		}

		r.log.Info("reconciler: restored missing peer",
			zap.String("device", name),
			zap.String("user", email),
		)

		_ = r.db.WriteAuditLog(ctx, &db.AuditLog{
			DeviceID: sql.NullString{String: deviceID, Valid: true},
			Event:    db.AuditEventPeerAdded,
			Metadata: db.AuditMeta("reason", "reconciler_restore"),
		})

		r.svc.emit(Event{Type: EventPeerAdded, DeviceID: deviceID})
	}

	if err := rows.Err(); err != nil {
		r.log.Error("reconciler: iterating active peers", zap.Error(err))
	}
}

// getGroupAgentIDs returns the agent IDs assigned to a group.
func (r *Reconciler) getGroupAgentIDs(ctx context.Context, groupID string) []string {
	groupAgentMap, err := r.db.GetGroupAgentMap(ctx)
	if err != nil {
		return nil
	}
	return groupAgentMap[groupID]
}

// buildPeerConfig constructs a wireguard.PeerConfig for a device. Routes are
// not part of it: they're enforced by applyForwardACL.
func (r *Reconciler) buildPeerConfig(_ context.Context, _, publicKey, assignedIP string) (*wireguard.PeerConfig, error) {
	ip := net.ParseIP(assignedIP).To4()
	if ip == nil {
		return nil, fmt.Errorf("invalid assigned IP %q", assignedIP)
	}
	return &wireguard.PeerConfig{PublicKey: publicKey, AssignedIP: ip}, nil
}

// applyForwardACL rebuilds the local forwarding ACL so each device can only
// reach its own routes (see wireguard.ApplyForwardACL). Devices of disabled
// users or disabled/unapproved devices get no rules, so forward nothing.
func (r *Reconciler) applyForwardACL(ctx context.Context) {
	rows, err := r.db.SQL().QueryContext(ctx, `
		SELECT d.id, d.assigned_ip
		FROM devices d
		JOIN users u ON u.id = d.user_id
		WHERE d.is_approved = TRUE AND d.is_active = TRUE AND u.is_active = TRUE
	`)
	if err != nil {
		r.log.Error("reconciler: querying devices for forwarding ACL", zap.Error(err))
		return
	}
	type devIP struct{ id, ip string }
	var devs []devIP
	for rows.Next() {
		var d devIP
		if err := rows.Scan(&d.id, &d.ip); err == nil {
			devs = append(devs, d)
		}
	}
	rows.Close()

	peers := make([]wireguard.PeerConfig, 0, len(devs))
	for _, d := range devs {
		routes, err := r.db.ListRoutesForDevice(ctx, d.id)
		if err != nil {
			r.log.Warn("reconciler: listing routes for ACL", zap.String("device_id", d.id), zap.Error(err))
			continue // no rules = no access for this device
		}
		allowed, excluded := db.SplitRouteCIDRs(routes)
		peers = append(peers, wireguard.PeerConfig{
			AssignedIP:  net.ParseIP(d.ip),
			AllowedIPs:  wireguard.ParseCIDRs(allowed),
			ExcludedIPs: wireguard.ParseCIDRs(excluded),
		})
	}
	if err := wireguard.ApplyForwardACL(r.svc.cfg.WireGuard.Interface, peers); err != nil {
		r.log.Error("reconciler: applying forwarding ACL", zap.Error(err))
	}
}

// sampleMetrics reads stats from WireGuard and writes a snapshot per peer.
func (r *Reconciler) sampleMetrics(ctx context.Context) {
	stats, err := r.peers.GetStats()
	if err != nil {
		r.log.Error("reconciler: getting WireGuard stats", zap.Error(err))
		return
	}

	for _, stat := range stats {
		dev, err := r.db.GetDeviceByPublicKey(ctx, stat.PublicKey)
		if errors.Is(err, sql.ErrNoRows) {
			// Peer in WireGuard but not in our DB — manually added, skip.
			continue
		}
		if err != nil {
			r.log.Error("reconciler: looking up device by public key", zap.Error(err))
			continue
		}

		snap := &db.MetricSnapshot{
			DeviceID:      dev.ID,
			BytesSent:     stat.BytesSent,
			BytesReceived: stat.BytesReceived,
			SourceIP:      stat.SourceIP,
		}
		if !stat.LastHandshake.IsZero() {
			snap.LastHandshake = sql.NullTime{Time: stat.LastHandshake, Valid: true}
		}

		r.log.Debug("metric sample",
			zap.String("device", dev.Name),
			zap.Int64("bytes_sent", stat.BytesSent),
			zap.Int64("bytes_received", stat.BytesReceived),
			zap.Time("last_handshake", stat.LastHandshake),
		)

		if err := r.db.InsertMetricSnapshot(ctx, snap); err != nil {
			r.log.Error("reconciler: inserting metric snapshot", zap.Error(err))
		}
	}
}

// pruneMetrics deletes old metric snapshots beyond the retention window.
func (r *Reconciler) pruneMetrics(ctx context.Context) {
	cutoff := time.Now().Add(-r.retain)
	n, err := r.db.PruneOldMetrics(ctx, cutoff)
	if err != nil {
		r.log.Error("reconciler: pruning old metrics", zap.Error(err))
		return
	}
	if n > 0 {
		r.log.Debug("reconciler: pruned old metric snapshots", zap.Int64("count", n))
	}
}