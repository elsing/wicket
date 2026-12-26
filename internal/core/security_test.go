package core

// DB-backed tests for the access-control paths: disabling users, group
// access, and agent tokens. They need Postgres: set WICKET_TEST_DSN (CI runs
// one as a service), e.g.
//
//	WICKET_TEST_DSN=postgres://wicket:wicket@localhost:5432/wicket_test?sslmode=disable go test ./internal/core

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"

	"github.com/wicket-vpn/wicket/internal/config"
	"github.com/wicket-vpn/wicket/internal/db"
	"github.com/wicket-vpn/wicket/internal/wireguard"
)

// fakePeers records peer changes instead of touching WireGuard.
type fakePeers struct {
	mu    sync.Mutex
	peers map[string]bool
}

func (f *fakePeers) AddPeer(p wireguard.PeerConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peers[p.PublicKey] = true
	return nil
}
func (f *fakePeers) RemovePeer(k string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.peers, k)
	return nil
}
func (f *fakePeers) ListPeers() ([]string, error)             { return nil, nil }
func (f *fakePeers) GetStats() ([]wireguard.PeerStats, error) { return nil, nil }

func testService(t *testing.T) (*Service, *db.DB) {
	t.Helper()
	dsn := os.Getenv("WICKET_TEST_DSN")
	if dsn == "" {
		t.Skip("WICKET_TEST_DSN not set; skipping DB-backed test")
	}
	database, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("opening test DB: %v", err)
	}
	t.Cleanup(func() { database.Close() })
	return NewService(database, &fakePeers{peers: map[string]bool{}}, &config.Config{}, zap.NewNop()), database
}

// fixture creates a user in a private group with one approved device.
func fixture(t *testing.T, s *Service, database *db.DB) (*db.User, *db.Group, *db.Device) {
	t.Helper()
	ctx := context.Background()
	id := uuid.NewString()
	user, err := s.HandleLogin(ctx, "sub-"+id, id+"@example.com", "Test", "test")
	if err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateGroup(ctx, "g-"+id, "", time.Hour, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AddUserToGroup(ctx, user.User.ID, group.ID); err != nil {
		t.Fatal(err)
	}
	_, pub, _ := wireguard.GenerateKeypair()
	dev, err := database.CreateDevice(ctx, &db.Device{
		UserID: user.User.ID, GroupID: group.ID, Name: "laptop", PublicKey: pub,
		AssignedIP: fmt.Sprintf("10.%d.%d.%d", rand.IntN(200)+20, rand.IntN(255), rand.IntN(253)+1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ApproveDevice(ctx, dev.ID); err != nil {
		t.Fatal(err)
	}
	return user.User, group, dev
}

func TestDisableUser(t *testing.T) {
	s, database := testService(t)
	ctx := context.Background()
	user, _, dev := fixture(t, s, database)

	sess, err := s.ActivateSession(ctx, dev.ID, user.ID, "test")
	if err != nil {
		t.Fatalf("activating session for active user: %v", err)
	}

	if err := s.SetUserActive(ctx, user.ID, false, "", "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := database.GetSessionByID(ctx, sess.ID); got.IsActive() {
		t.Error("disabling the user did not revoke their session")
	}
	if _, err := s.ActivateSession(ctx, dev.ID, user.ID, "test"); !errors.Is(err, ErrUserDisabled) {
		t.Errorf("disabled user activated a session: err=%v", err)
	}
	// Logging in through the IdP must not re-enable the account.
	if _, err := s.HandleLogin(ctx, user.OIDCSub, user.Email, "Test", "test"); !errors.Is(err, ErrUserDisabled) {
		t.Errorf("disabled user logged in: err=%v", err)
	}
	if u, _ := database.GetUserByID(ctx, user.ID); u.IsActive {
		t.Error("login re-enabled a disabled user")
	}

	if err := s.SetUserActive(ctx, user.ID, true, "", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateSession(ctx, dev.ID, user.ID, "test"); err != nil {
		t.Errorf("re-enabled user can't activate: %v", err)
	}
}

func TestActivateSessionNeedsGroupAccess(t *testing.T) {
	s, database := testService(t)
	ctx := context.Background()
	user, group, dev := fixture(t, s, database)

	if err := database.RemoveUserFromGroup(ctx, user.ID, group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateSession(ctx, dev.ID, user.ID, "test"); err == nil {
		t.Error("user removed from the group could still activate a session")
	}
}

func TestVerifyAgentToken(t *testing.T) {
	s, database := testService(t)
	ctx := context.Background()

	secret, hash, err := s.GenerateAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	_, pub, _ := wireguard.GenerateKeypair()
	agent, err := database.CreateAgent(ctx, "a-"+uuid.NewString(), "", hash, "", "", pub, "")
	if err != nil {
		t.Fatal(err)
	}

	if got, err := s.VerifyAgentToken(ctx, AgentToken(agent.ID, secret)); err != nil || got.ID != agent.ID {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := s.VerifyAgentToken(ctx, AgentToken(agent.ID, secret+"x")); err == nil {
		t.Error("wrong secret accepted")
	}
	if _, err := s.VerifyAgentToken(ctx, AgentToken(uuid.NewString(), secret)); err == nil {
		t.Error("token accepted for another agent ID")
	}

	// Legacy tokens (no ID prefix) still work.
	legacy := "legacy-" + uuid.NewString()
	legacyHash, _ := bcrypt.GenerateFromPassword([]byte(legacy), bcrypt.MinCost)
	_, pub2, _ := wireguard.GenerateKeypair()
	old, err := database.CreateAgent(ctx, "a-"+uuid.NewString(), "", string(legacyHash), "", "", pub2, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.VerifyAgentToken(ctx, legacy); err != nil || got.ID != old.ID {
		t.Errorf("legacy token rejected: %v", err)
	}

	if err := database.DeactivateAgent(ctx, agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAgentToken(ctx, AgentToken(agent.ID, secret)); err == nil {
		t.Error("revoked agent's token accepted")
	}
}
