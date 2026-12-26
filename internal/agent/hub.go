package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"

	"github.com/wicket-vpn/wicket/internal/db"
)

// ConnectedAgent represents one live agent WebSocket connection.
type ConnectedAgent struct {
	ID      string
	Name    string
	VPNPool string
	send    chan Envelope
	conn    *websocket.Conn
}

// EventEmitter is a function that emits an event to the WebSocket hub.
type EventEmitter func(eventType, agentID string)

// Hub manages all connected agent WebSocket connections.
// It is the server-side counterpart to the agent binary.
type Hub struct {
	log       *zap.Logger
	db        *db.DB
	emitEvent EventEmitter // optional: emit events to admin WS clients

	mu     sync.RWMutex
	agents map[string]*ConnectedAgent // agentID -> connection
}

// New creates an agent Hub.
func New(database *db.DB, log *zap.Logger) *Hub {
	return &Hub{
		log:    log,
		db:     database,
		agents: make(map[string]*ConnectedAgent),
	}
}

// SetEventEmitter wires in a function to emit events to the WS hub.
func (h *Hub) SetEventEmitter(fn EventEmitter) {
	h.emitEvent = fn
}

// ConnectedIDs returns the IDs of all currently connected agents.
func (h *Hub) ConnectedIDs() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ids := make([]string, 0, len(h.agents))
	for id := range h.agents {
		ids = append(ids, id)
	}
	return ids
}

// IsConnected reports whether an agent is currently connected.
func (h *Hub) IsConnected(agentID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.agents[agentID]
	return ok
}

// SendPeerAdd sends a peer.add message to all agents assigned to the given groups.
// peer must be JSON-serialisable and decode to a PeerConfig on the agent side.
func (h *Hub) SendPeerAdd(agentIDs []string, peer interface{}) {
	msg := Envelope{
		Type:    MsgPeerAdd,
		MsgID:   newMsgID(),
		Payload: peer,
	}
	h.sendToAgents(agentIDs, msg)
}

// SendPeerRemove sends a peer.remove message to all agents assigned to the given groups.
func (h *Hub) SendPeerRemove(agentIDs []string, publicKey, deviceID string) {
	msg := Envelope{
		Type:  MsgPeerRemove,
		MsgID: newMsgID(),
		Payload: PeerRemovePayload{
			PublicKey: publicKey,
			DeviceID:  deviceID,
		},
	}
	h.sendToAgents(agentIDs, msg)
}

func (h *Hub) sendToAgents(agentIDs []string, msg Envelope) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, id := range agentIDs {
		if conn, ok := h.agents[id]; ok {
			select {
			case conn.send <- msg:
			default:
				h.log.Warn("agent send buffer full", zap.String("agent_id", id))
			}
		}
	}
}

// HandleConnect upgrades an HTTP request to a WebSocket agent connection.
// The agent must have already been authenticated (agentID verified).
func (h *Hub) HandleConnect(w http.ResponseWriter, r *http.Request, agentID string, syncPayload SyncPayload) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: []string{"*"},
	})
	if err != nil {
		h.log.Warn("agent WebSocket upgrade failed", zap.Error(err))
		return
	}

	a, err := h.db.GetAgentByID(r.Context(), agentID)
	if err != nil {
		conn.Close(websocket.StatusInternalError, "agent not found")
		return
	}

	ca := &ConnectedAgent{
		ID:      agentID,
		Name:    a.Name,
		VPNPool: a.VPNPool,
		send:    make(chan Envelope, 64),
		conn:    conn,
	}

	h.mu.Lock()
	old := h.agents[agentID]
	h.agents[agentID] = ca
	h.mu.Unlock()
	if old != nil {
		// Same agent reconnected (or a duplicate install): newest wins. Closed
		// outside the lock: Close waits for the peer's close frame.
		old.conn.Close(websocket.StatusPolicyViolation, "replaced by a newer connection")
	}

	h.log.Info("agent connected", zap.String("agent", a.Name), zap.String("pool", a.VPNPool))
	if h.emitEvent != nil {
		h.emitEvent("agent.connected", agentID)
	}

	// Touch last_seen in DB
	_ = h.db.TouchAgentSeen(r.Context(), agentID)

	// Send full sync immediately, then request stats twice:
	// once immediately (picks up any existing peers) and once after a short
	// delay to catch handshakes that complete just after the sync is applied.
	ca.send <- Envelope{Type: MsgSync, MsgID: newMsgID(), Payload: syncPayload}
	ca.send <- Envelope{Type: MsgRequestStats, MsgID: newMsgID()}
	go func() {
		time.Sleep(8 * time.Second)
		h.mu.RLock()
		_, still := h.agents[agentID]
		h.mu.RUnlock()
		if still {
			ca.send <- Envelope{Type: MsgRequestStats, MsgID: newMsgID()}
		}
	}()

	defer func() {
		h.mu.Lock()
		if h.agents[agentID] == ca { // don't evict a newer connection
			delete(h.agents, agentID)
		}
		h.mu.Unlock()
		h.log.Info("agent disconnected", zap.String("agent", a.Name))
		if h.emitEvent != nil {
			h.emitEvent("agent.disconnected", agentID)
		}
	}()

	h.serveAgent(r.Context(), ca)
}

func (h *Hub) serveAgent(ctx context.Context, ca *ConnectedAgent) {
	// Read loop — required by nhooyr.io/websocket, also processes acks/status.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			var msg Envelope
			if err := wsjson.Read(ctx, ca.conn, &msg); err != nil {
				return
			}
			h.handleAgentMessage(ca, msg)
		}
	}()

	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-ctx.Done():
			ca.conn.Close(websocket.StatusNormalClosure, "server shutting down")
			return
		case <-readDone:
			return
		case msg, ok := <-ca.send:
			if !ok {
				ca.conn.Close(websocket.StatusNormalClosure, "")
				return
			}
			wCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := wsjson.Write(wCtx, ca.conn, msg)
			cancel()
			if err != nil {
				h.log.Debug("agent write error", zap.String("agent", ca.Name), zap.Error(err))
				return
			}
		case <-ping.C:
			pingCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err := ca.conn.Ping(pingCtx)
			cancel()
			if err != nil {
				h.log.Debug("agent ping timeout", zap.String("agent", ca.Name))
				return
			}
			// Update last_seen on each successful ping
			_ = h.db.TouchAgentSeen(context.Background(), ca.ID)
		}
	}
}

// Disconnect closes an agent's live connection, if any (on revoke/delete).
// The agent's reconnect then fails token verification.
func (h *Hub) Disconnect(agentID string) {
	if h == nil {
		return
	}
	h.mu.RLock()
	ca := h.agents[agentID]
	h.mu.RUnlock()
	if ca != nil {
		ca.conn.Close(websocket.StatusPolicyViolation, "agent revoked")
	}
}

func (h *Hub) handleAgentMessage(ca *ConnectedAgent, msg Envelope) {
	switch msg.Type {
	case MsgReady:
		// Agent is connected. The WireGuard public key is now server-generated and
		// stored at agent creation time — no need to update it from the ready message.
		// We log the agent's hostname for diagnostics.
		if b, err := json.Marshal(msg.Payload); err == nil {
			var payload ReadyPayload
			if err := json.Unmarshal(b, &payload); err == nil {
				h.log.Info("agent ready",
					zap.String("agent", ca.Name),
					zap.String("hostname", payload.Hostname),
					zap.String("version", payload.AgentVersion),
				)
			}
		}
	case MsgAck:
		// Could log or track ack for reliability; for now just debug
		h.log.Debug("agent ack", zap.String("agent", ca.Name), zap.String("msg_id", msg.MsgID))
	case MsgStatus:
		h.log.Debug("agent status", zap.String("agent", ca.Name))
		var payload StatusPayload
		if raw, err := json.Marshal(msg.Payload); err == nil {
			if err := json.Unmarshal(raw, &payload); err == nil {
				go h.writeAgentMetrics(ca.ID, payload)
			}
		}
	case MsgError:
		h.log.Warn("agent reported error", zap.String("agent", ca.Name))
	}
}

// writeAgentMetrics writes per-peer WireGuard stats from an agent status
// report. Only devices in the agent's own groups are accepted, so one agent
// can't write metrics (or source IPs) for devices it doesn't serve.
func (h *Hub) writeAgentMetrics(agentID string, payload StatusPayload) {
	ctx := context.Background()
	groups, err := getAgentGroups(ctx, h.db, agentID)
	if err != nil {
		h.log.Warn("agent metrics: loading agent groups", zap.Error(err))
		return
	}
	served := make(map[string]bool, len(groups))
	for _, g := range groups {
		served[g.ID] = true
	}
	for _, ps := range payload.PeerStats {
		dev, err := h.db.GetDeviceByPublicKey(ctx, ps.PublicKey)
		if err != nil || !served[dev.GroupID] {
			continue // unknown peer, or not this agent's device
		}
		snap := &db.MetricSnapshot{
			DeviceID:      dev.ID,
			BytesSent:     ps.BytesSent,
			BytesReceived: ps.BytesReceived,
			SourceIP:      ps.SourceIP,
		}
		if !ps.LastHandshake.IsZero() {
			snap.LastHandshake = sql.NullTime{Time: ps.LastHandshake, Valid: true}
		}
		if err := h.db.InsertMetricSnapshot(ctx, snap); err != nil {
			h.log.Warn("writing agent metric snapshot", zap.Error(err))
		}
	}
}

func newMsgID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

// BuildSyncPayload builds the SyncPayload for an agent from the DB.
// Contains all active peers from groups assigned to this agent.
func BuildSyncPayload(ctx context.Context, database *db.DB, agentID, wgInterface, privateKey string, listenPort int) (SyncPayload, error) {
	// Fetch agent record to get VPN pool for interface address calculation
	agentRecord, err := database.GetAgentByID(ctx, agentID)
	if err != nil {
		return SyncPayload{}, fmt.Errorf("fetching agent: %w", err)
	}
	vpnPool := agentRecord.VPNPool

	// Get all groups assigned to this agent
	groups, err := getAgentGroups(ctx, database, agentID)
	if err != nil {
		return SyncPayload{}, err
	}

	var peers []PeerConfig
	seen := make(map[string]bool)

	for _, g := range groups {
		// Only devices with an active (non-expired, non-revoked) session are peers.
		// This is the core security invariant: no session = no routing.
		sessions, err := database.ListActiveSessions(ctx)
		if err != nil {
			continue
		}
		for _, s := range sessions {
			dev, err := database.GetDeviceByID(ctx, s.DeviceID)
			if err != nil || dev.GroupID != g.ID || !dev.IsApproved || !dev.IsActive {
				continue
			}
			if owner, err := database.GetUserByID(ctx, dev.UserID); err != nil || !owner.IsActive {
				continue
			}
			if seen[dev.PublicKey] {
				continue
			}
			seen[dev.PublicKey] = true

			routes, _ := database.ListRoutesForDevice(ctx, dev.ID)
			allowedIPs, excludedIPs := db.SplitRouteCIDRs(routes)

			peers = append(peers, PeerConfig{
				PublicKey:   dev.PublicKey,
				AssignedIP:  dev.AssignedIP + "/32",
				AllowedIPs:  allowedIPs,
				ExcludedIPs: excludedIPs,
				DeviceID:   dev.ID,
				DeviceName: dev.Name,
				ExpiresAt:  s.ExpiresAt,
			})
		}
	}

	// Compute interface address: last usable IP in pool (broadcast - 1).
	// e.g. 10.100.36.0/27 → 10.100.36.30/27
	interfaceAddr := ""
	if vpnPool != "" {
		if _, ipNet, err := net.ParseCIDR(vpnPool); err == nil {
			ifIP := lastUsableIP(ipNet)
			if ifIP != nil {
				ones, _ := ipNet.Mask.Size()
				interfaceAddr = fmt.Sprintf("%s/%d", ifIP.String(), ones)
			}
		}
	}

	return SyncPayload{
		Peers:            peers,
		Interface:        wgInterface,
		ListenPort:       listenPort,
		PrivateKey:       privateKey,
		InterfaceAddress: interfaceAddr,
	}, nil
}

// broadcastIP and lastUsableIP are IP helpers used for agent interface addressing.
func broadcastIP(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	if ip == nil {
		return n.IP
	}
	bcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		bcast[i] = ip[i] | ^n.Mask[i]
	}
	return bcast
}

func lastUsableIP(n *net.IPNet) net.IP {
	bcast := broadcastIP(n)
	clone := make(net.IP, len(bcast))
	copy(clone, bcast)
	// decrement
	for i := len(clone) - 1; i >= 0; i-- {
		clone[i]--
		if clone[i] != 0xFF {
			break
		}
	}
	return clone
}

func getAgentGroups(ctx context.Context, database *db.DB, agentID string) ([]*db.Group, error) {
	groupAgentMap, err := database.GetGroupAgentMap(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := database.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	var result []*db.Group
	for _, g := range groups {
		for _, aid := range groupAgentMap[g.ID] {
			if aid == agentID {
				result = append(result, g)
				break
			}
		}
	}
	return result, nil
}
