package core

import (
	"context"

	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"

	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"

	"github.com/wicket-vpn/wicket/internal/db"
	"github.com/wicket-vpn/wicket/internal/wireguard"
)

// DB returns the underlying DB for admin handlers that need direct access.
// Use sparingly — prefer service methods where possible.
func (s *Service) DB() *db.DB {
	return s.db
}

// WriteAuditLog is a convenience wrapper for admin handlers.
// WriteAdminAuditLog logs an admin action with optional metadata.
func (s *Service) WriteAdminAuditLog(ctx context.Context, actorID, event, ip, metadata string) {
	// Only set user_id if actorID refers to a row in the users table.
	// Local admins live in local_admins and must not be passed as a users FK.
	userID := actorID
	if actorID != "" {
		if _, err := s.db.GetUserByID(ctx, actorID); err != nil {
			// Not a user — local admin or system actor. Store in metadata instead.
			userID = ""
			if metadata == "" {
				metadata = "{}"
			}
			// Append actor to metadata
			if metadata == "{}" {
				metadata = `{"actor":"` + actorID + `"}`
			}
		}
	}
	if err := s.db.WriteAuditLog(ctx, &db.AuditLog{
		UserID:    sql.NullString{String: userID, Valid: userID != ""},
		Event:     event,
		IPAddress: ip,
		Metadata:  metadata,
	}); err != nil {
		s.log.Warn("writing admin audit log", zap.Error(err))
	}
}

func (s *Service) WriteAuditLog(ctx context.Context, deviceID, userID, event, ip string) {
	entry := &db.AuditLog{
		UserID:    sql.NullString{String: userID, Valid: userID != ""},
		DeviceID:  sql.NullString{String: deviceID, Valid: deviceID != ""},
		Event:     event,
		IPAddress: ip,
	}
	if err := s.db.WriteAuditLog(ctx, entry); err != nil {
		// FK violation — drop the offending reference and retry.
		entry.UserID = sql.NullString{}
		entry.DeviceID = sql.NullString{}
		if err2 := s.db.WriteAuditLog(ctx, entry); err2 != nil {
			s.log.Warn("writing audit log", zap.Error(err2))
		}
	}
}

// GetDeviceByIDForUser returns a device if it belongs to the given user.
func (s *Service) GetDeviceByIDForUser(ctx context.Context, deviceID, userID string) (*db.Device, error) {
	dev, err := s.db.GetDeviceByID(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if dev.UserID != userID {
		return nil, fmt.Errorf("device not found")
	}
	return dev, nil
}

// GenerateAgentToken generates a random plaintext token and its bcrypt hash.
// Returns (plaintext, hash, error). The plaintext is shown once; only the hash is stored.
func (s *Service) GenerateAgentToken() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generating random token: %w", err)
	}

	token := base64.RawURLEncoding.EncodeToString(b)

	hash, err := bcrypt.GenerateFromPassword([]byte(token), bcrypt.DefaultCost)
	if err != nil {
		return "", "", fmt.Errorf("hashing token: %w", err)
	}

	return token, string(hash), nil
}

// GenerateAgentKeypair generates a WireGuard keypair for a new agent.
// Returns (privateKey, publicKey, error). Both are stored server-side so the
// agent can be restored without invalidating existing device configs.
func (s *Service) GenerateAgentKeypair() (string, string, error) {
	return wireguard.GenerateKeypair()
}

// DeriveAgentPublicKey derives the WireGuard public key from a given private key.
// Used when importing an existing agent key via the CLI.
func (s *Service) DeriveAgentPublicKey(privateKey string) (string, error) {
	return wireguard.ServerPublicKey(privateKey)
}


// AgentToken builds the token handed to the agent: "<agentID>.<secret>". The
// ID prefix lets VerifyAgentToken check one bcrypt hash instead of all of them.
func AgentToken(agentID, secret string) string { return agentID + "." + secret }

// VerifyAgentToken returns the active agent the token belongs to.
// Tokens issued before the "<agentID>." prefix existed are still accepted,
// at the cost of one bcrypt comparison per active agent.
func (s *Service) VerifyAgentToken(ctx context.Context, token string) (*db.Agent, error) {
	if id, secret, ok := strings.Cut(token, "."); ok {
		agent, err := s.db.GetAgentByID(ctx, id)
		if err != nil || !agent.IsActive ||
			bcrypt.CompareHashAndPassword([]byte(agent.TokenHash), []byte(secret)) != nil {
			return nil, fmt.Errorf("invalid agent token")
		}
		return agent, nil
	}

	// ponytail: legacy tokens, O(agents) bcrypt per attempt; /agent/connect is
	// rate-limited per IP. Re-register old agents to move them to the new format.
	agents, err := s.db.GetActiveAgents(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading agents: %w", err)
	}
	for _, agent := range agents {
		if err := bcrypt.CompareHashAndPassword([]byte(agent.TokenHash), []byte(token)); err == nil {
			return agent, nil
		}
	}
	return nil, fmt.Errorf("invalid agent token")
}

// TriggerReconcile schedules an immediate reconcile pass (e.g. after route
// changes, so the forwarding ACL and agent peers update without waiting).
func (s *Service) TriggerReconcile() {
	if s.reconciler != nil {
		s.reconciler.Trigger()
	}
}

// SetUserActive enables or disables a user. Disabling revokes every active VPN
// session of the user's devices immediately; the user can't log in again and
// auto-renew / always-connected sessions are not restored (ActivateSession
// refuses disabled owners) until an admin re-enables them.
func (s *Service) SetUserActive(ctx context.Context, userID string, active bool, actorID, ip string) error {
	if err := s.db.SetUserActive(ctx, userID, active); err != nil {
		return err
	}
	event := db.AuditEventUserEnabled
	if !active {
		event = db.AuditEventUserDisabled
		devices, err := s.db.ListDevicesByUser(ctx, userID)
		if err != nil {
			return fmt.Errorf("listing devices: %w", err)
		}
		for _, dev := range devices {
			if sess, err := s.db.GetActiveSessionForDevice(ctx, dev.ID); err == nil && sess != nil {
				if err := s.RevokeSession(ctx, sess.ID, actorID, ip, true); err != nil {
					s.log.Warn("disable user: revoking session", zap.String("device", dev.Name), zap.Error(err))
				}
			}
		}
	}
	s.WriteAdminAuditLog(ctx, actorID, event, ip, db.AuditMeta("user_id", userID))
	s.TriggerReconcile()
	return nil
}
