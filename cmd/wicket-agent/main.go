// wicket-agent runs on a remote server and manages a local WireGuard interface
// under instruction from the Wicket core server.
//
// Usage:
//
//	wicket-agent --server wss://admin.vpn.example.com --token <token> \
//	             --interface wg1 --listen-port 51820
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"strings"
	"syscall"
	"time"

	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"

	"github.com/wicket-vpn/wicket/internal/agent"
	"github.com/wicket-vpn/wicket/internal/wireguard"
)

var (
	serverURL         = flag.String("server", "", "Wicket admin WebSocket URL e.g. wss://admin.vpn.example.com")
	// Secrets default to env vars (set via the systemd EnvironmentFile) so they
	// never appear in the process arguments, which every local user can read.
	token             = flag.String("token", os.Getenv("WICKET_AGENT_TOKEN"), "Agent authentication token (default $WICKET_AGENT_TOKEN)")
	iface             = flag.String("interface", "wg1", "WireGuard interface name to manage")
	listenPort        = flag.Int("listen-port", 51820, "WireGuard listen port")
	privateKey        = flag.String("private-key", os.Getenv("WICKET_AGENT_PRIVATE_KEY"), "Legacy WireGuard private key fallback (default $WICKET_AGENT_PRIVATE_KEY)")
	keepPeersOnDiscon = flag.Bool("keep-peers-on-disconnect", true, "Keep WireGuard peers when disconnected from Wicket (recommended)")
	allowInsecure     = flag.Bool("allow-insecure", false, "Allow a plain ws:// server URL (token and WireGuard key sent unencrypted)")
	generateKey       = flag.Bool("generate-key", false, "Generate a WireGuard private key and print it, then exit")
	version           = "dev"
)

// removeAgent uninstalls the agent: stops the service, removes the binary and key file.
func removeAgent() {
	fmt.Println("[wicket-agent] Removing wicket-agent...")

	steps := [][]string{
		{"systemctl", "stop", "wicket-agent"},
		{"systemctl", "disable", "wicket-agent"},
		{"systemctl", "daemon-reload"},
	}

	for _, args := range steps {
		if err := exec.Command(args[0], args[1:]...).Run(); err != nil {
			// Non-fatal — service may not be installed
			fmt.Printf("[wicket-agent] Note: %s: %v\n", args[0], err)
		}
	}

	files := []string{
		"/etc/systemd/system/wicket-agent.service",
		"/usr/local/bin/wicket-agent",
		"/etc/wicket-agent.key",
		"/etc/wicket-agent.env",
	}

	for _, f := range files {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			fmt.Printf("[wicket-agent] Could not remove %s: %v\n", f, err)
		} else if err == nil {
			fmt.Printf("[wicket-agent] Removed %s\n", f)
		}
	}

	fmt.Println("[wicket-agent] Removed.")
	fmt.Println("[wicket-agent] Note: WireGuard interface may still be up.")
	fmt.Println("[wicket-agent] To remove it: ip link delete <interface>")
}

func main() {
	// Handle subcommands before flag parsing
	if len(os.Args) > 1 && os.Args[1] == "remove" {
		removeAgent()
		return
	}

	flag.Parse()

	// --generate-key: print a new private key and exit (used by install scripts)
	if *generateKey {
		priv, pub, err := wireguard.GenerateKeypair()
		if err != nil {
			fmt.Fprintf(os.Stderr, "generating keypair: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("PRIVATE_KEY=%s\n", priv)
		fmt.Fprintf(os.Stderr, "Public key: %s\n", pub)
		return
	}

	if *serverURL == "" || *token == "" {
		fmt.Fprintln(os.Stderr, "usage: wicket-agent --server <wss://...> --token <token> [--interface wg1] [--listen-port 51820] [--private-key <key>]")
		os.Exit(1)
	}

	// The token goes up and the WireGuard private key comes down this
	// connection, so refuse cleartext unless explicitly allowed.
	if strings.HasPrefix(*serverURL, "ws://") && !*allowInsecure {
		fmt.Fprintln(os.Stderr, "refusing plain ws:// server URL: the agent token and WireGuard private key would be sent unencrypted. Use wss://, or pass -allow-insecure (e.g. for a server on localhost or a trusted private network).")
		os.Exit(1)
	}

	// The server sends the WireGuard private key in the first sync message.
	// --private-key is a legacy fallback for agent records created before
	// server-side key storage was introduced. New agents don't need it.
	if *privateKey != "" {
		log.Printf("Note: --private-key flag set; will be used only if server does not provide a key")
	}

	if err := setupInterface(*iface); err != nil {
		log.Fatalf("setting up WireGuard interface %s: %v", *iface, err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	log.Printf("wicket-agent %s starting, interface: %s, server: %s", version, *iface, *serverURL)
	runLoop(ctx, *privateKey)
}

// runLoop connects to Wicket and reconnects on disconnect.
func runLoop(ctx context.Context, privKey string) {
	for {
		if err := connect(ctx, privKey); err != nil && ctx.Err() == nil {
			log.Printf("Connection lost: %v — reconnecting in 10s", err)
			if !*keepPeersOnDiscon {
				log.Printf("Clearing peers due to --keep-peers-on-disconnect=false")
				if pm, err := wireguard.NewLocalPeerManager(*iface); err == nil {
					keys, _ := pm.ListPeers()
					for _, k := range keys {
						_ = pm.RemovePeer(k)
					}
					pm.Close()
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
		if ctx.Err() != nil {
			log.Println("Agent shutting down")
			return
		}
	}
}

// expiryTracker manages per-peer expiry timers.
// When a session expires, the peer is automatically removed from WireGuard.
type expiryTracker struct {
	mu     sync.Mutex
	timers map[string]*time.Timer // publicKey -> timer
	pm     *wireguard.LocalPeerManager
}

func newExpiryTracker(pm *wireguard.LocalPeerManager) *expiryTracker {
	return &expiryTracker{
		timers: make(map[string]*time.Timer),
		pm:     pm,
	}
}

// set schedules removal of publicKey at expiresAt.
// If expiresAt is zero, no timer is set (unlimited session).
// Cancels any existing timer for the same key first.
func (t *expiryTracker) set(publicKey string, expiresAt time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Cancel existing timer for this peer
	if existing, ok := t.timers[publicKey]; ok {
		existing.Stop()
		delete(t.timers, publicKey)
	}

	if expiresAt.IsZero() {
		return // no expiry
	}

	delay := time.Until(expiresAt)
	if delay <= 0 {
		// Already expired — remove immediately
		log.Printf("[expiry] peer %s already expired, removing", publicKey[:8])
		_ = t.pm.RemovePeer(publicKey)
		return
	}

	log.Printf("[expiry] peer %s expires in %s", publicKey[:8], delay.Round(time.Second))
	timer := time.AfterFunc(delay, func() {
		log.Printf("[expiry] session expired for peer %s, removing", publicKey[:8])
		if err := t.pm.RemovePeer(publicKey); err != nil {
			log.Printf("[expiry] failed to remove peer %s: %v", publicKey[:8], err)
		}
		t.mu.Lock()
		delete(t.timers, publicKey)
		t.mu.Unlock()
	})
	t.timers[publicKey] = timer
}

// cancel stops the expiry timer for publicKey (called on explicit peer.remove).
func (t *expiryTracker) cancel(publicKey string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer, ok := t.timers[publicKey]; ok {
		timer.Stop()
		delete(t.timers, publicKey)
	}
}

// cancelAll stops all timers (called on disconnect).
func (t *expiryTracker) cancelAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, timer := range t.timers {
		timer.Stop()
		delete(t.timers, k)
	}
}

func connect(ctx context.Context, localPrivKey string) error {
	wsURL := *serverURL
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: map[string][]string{
			"Authorization": {"Bearer " + *token},
		},
	})
	if err != nil {
		return fmt.Errorf("connecting to %s: %w", wsURL, err)
	}
	defer conn.CloseNow()

	log.Println("Connected to Wicket core")

	// Send ready message without a public key yet — the server will send
	// the canonical private key in the first sync message.
	hostname, _ := os.Hostname()
	if err := wsjson.Write(ctx, conn, agent.Envelope{
		Type: agent.MsgReady,
		Payload: agent.ReadyPayload{
			AgentVersion: version,
			Hostname:     hostname,
			ConnectedAt:  time.Now(),
		},
	}); err != nil {
		return fmt.Errorf("sending ready: %w", err)
	}

	// Read the first message — must be a sync containing the private key.
	var firstEnv agent.Envelope
	if err := wsjson.Read(ctx, conn, &firstEnv); err != nil {
		return fmt.Errorf("reading initial sync: %w", err)
	}
	if firstEnv.Type != agent.MsgSync {
		return fmt.Errorf("expected sync as first message, got %s", firstEnv.Type)
	}
	syncPayload, err := decodePayload[agent.SyncPayload](firstEnv.Payload)
	if err != nil {
		return fmt.Errorf("decoding initial sync: %w", err)
	}

	// Use the server-provided private key if present; fall back to the local
	// one for agents created before server-side key generation was introduced.
	privKey := syncPayload.PrivateKey
	if privKey == "" {
		if localPrivKey == "" {
			return fmt.Errorf("server did not provide a private key and no --private-key flag set")
		}
		log.Printf("Server did not send a private key — using local --private-key flag (legacy agent record)")
		privKey = localPrivKey
	} else {
		pubKey, _ := wireguard.ServerPublicKey(privKey)
		log.Printf("Using server-provided WireGuard key, public key: %s...", pubKey[:8])
	}

	// Now configure WireGuard with the resolved key.
	pm, err := wireguard.NewLocalPeerManager(*iface)
	if err != nil {
		return fmt.Errorf("opening WireGuard interface %s: %w", *iface, err)
	}
	defer pm.Close()

	if err := pm.ConfigureServer(privKey, *listenPort); err != nil {
		return fmt.Errorf("configuring WireGuard: %w", err)
	}

	expiry := newExpiryTracker(pm)
	defer expiry.cancelAll()

	// Apply the initial sync payload now that WireGuard is configured.
	log.Printf("Sync received: %d peers", len(syncPayload.Peers))
	for _, p := range syncPayload.Peers {
		expiry.set(p.PublicKey, p.ExpiresAt)
	}
	if err := applySync(pm, expiry, syncPayload); err != nil {
		log.Printf("Error applying initial sync: %v", err)
	}

	// Send stats every 30s alongside the server's ping.
	statsTicker := time.NewTicker(30 * time.Second)
	defer statsTicker.Stop()

	// Message loop — multiplexed with stats ticker.
	readCh := make(chan agent.Envelope, 8)
	errCh := make(chan error, 1)
	go func() {
		for {
			var env agent.Envelope
			if err := wsjson.Read(ctx, conn, &env); err != nil {
				errCh <- err
				return
			}
			readCh <- env
		}
	}()

	for {
		select {
		case env := <-readCh:
			if err := handleMessage(ctx, conn, pm, expiry, env); err != nil {
				log.Printf("Error handling %s: %v", env.Type, err)
			}
		case err := <-errCh:
			return fmt.Errorf("reading message: %w", err)
		case <-statsTicker.C:
			sendStats(ctx, conn, pm)
		}
	}
}

// sendStats reads WireGuard peer stats and sends them to the server.
func sendStats(ctx context.Context, conn *websocket.Conn, pm *wireguard.LocalPeerManager) {
	stats, err := pm.GetStats()
	if err != nil {
		log.Printf("getting WireGuard stats: %v", err)
		return
	}
	peerStats := make([]agent.PeerStats, 0, len(stats))
	for _, s := range stats {
		peerStats = append(peerStats, agent.PeerStats{
			PublicKey:     s.PublicKey,
			BytesSent:     s.BytesSent,
			BytesReceived: s.BytesReceived,
			LastHandshake: s.LastHandshake,
			SourceIP:      s.SourceIP,
		})
	}
	_ = wsjson.Write(ctx, conn, agent.Envelope{
		Type: agent.MsgStatus,
		Payload: agent.StatusPayload{
			PeerCount:  len(peerStats),
			ReportedAt: time.Now(),
			PeerStats:  peerStats,
		},
	})
}

func handleMessage(ctx context.Context, conn *websocket.Conn, pm *wireguard.LocalPeerManager, expiry *expiryTracker, env agent.Envelope) error {
	switch env.Type {
	case agent.MsgRequestStats:
		// Server is requesting an immediate stats report — send now rather than
		// waiting for the next 30s ticker. Useful on connect to populate metrics fast.
		sendStats(ctx, conn, pm)
		return nil

	case agent.MsgSync:
		payload, err := decodePayload[agent.SyncPayload](env.Payload)
		if err != nil {
			return fmt.Errorf("decoding sync: %w", err)
		}
		log.Printf("Sync received: %d peers", len(payload.Peers))
		// Register expiry timers for all peers in the sync
		for _, p := range payload.Peers {
			expiry.set(p.PublicKey, p.ExpiresAt)
		}
		return applySync(pm, expiry, payload)

	case agent.MsgPeerAdd:
		payload, err := decodePayload[agent.PeerConfig](env.Payload)
		if err != nil {
			return fmt.Errorf("decoding peer.add: %w", err)
		}
		log.Printf("Adding peer: %s (%s) expires: %s", payload.DeviceName, payload.AssignedIP,
			payload.ExpiresAt.Format(time.RFC3339))
		opErr := addPeer(pm, payload)
		if opErr == nil {
			expiry.set(payload.PublicKey, payload.ExpiresAt)
			applyACL()
		}
		return sendAck(ctx, conn, env.MsgID, opErr)

	case agent.MsgPeerRemove:
		payload, err := decodePayload[agent.PeerRemovePayload](env.Payload)
		if err != nil {
			return fmt.Errorf("decoding peer.remove: %w", err)
		}
		log.Printf("Removing peer: %s (device %s)", payload.PublicKey[:8], payload.DeviceID[:8])
		expiry.cancel(payload.PublicKey) // cancel timer — server is handling removal
		opErr := pm.RemovePeer(payload.PublicKey)
		delete(aclPeers, payload.PublicKey)
		applyACL()
		return sendAck(ctx, conn, env.MsgID, opErr)

	default:
		log.Printf("Unknown message type: %s", env.Type)
	}
	return nil
}

// applySync reconciles the full peer list from Wicket.
func applySync(pm *wireguard.LocalPeerManager, expiry *expiryTracker, payload agent.SyncPayload) error {
	// Set the interface IP address if provided in the sync payload.
	// This ensures the agent's WireGuard interface has the correct address
	// (the .1 of its VPN pool) for routing to work.
	if payload.InterfaceAddress != "" {
		if err := exec.Command("ip", "addr", "replace", payload.InterfaceAddress,
			"dev", *iface).Run(); err != nil {
			log.Printf("Warning: setting interface address %s: %v", payload.InterfaceAddress, err)
		} else {
			log.Printf("Interface %s address set to %s", *iface, payload.InterfaceAddress)
		}
	}

	currentKeys, err := pm.ListPeers()
	if err != nil {
		return fmt.Errorf("listing current peers: %w", err)
	}
	current := make(map[string]bool, len(currentKeys))
	for _, k := range currentKeys {
		current[k] = true
	}

	clear(aclPeers) // sync is the full peer list: rebuild the ACL from scratch
	defer applyACL()
	desired := make(map[string]bool, len(payload.Peers))
	for _, p := range payload.Peers {
		desired[p.PublicKey] = true
		if err := addPeer(pm, p); err != nil {
			log.Printf("Failed to add peer %s: %v", p.DeviceName, err)
		}
	}

	// Remove peers that are no longer in the desired state
	for key := range current {
		if !desired[key] {
			log.Printf("Removing stale peer: %s...", key[:8])
			expiry.cancel(key) // cancel any local timer — peer is gone
			if err := pm.RemovePeer(key); err != nil {
				log.Printf("Failed to remove peer: %v", err)
			}
		}
	}
	log.Printf("Sync complete: %d active peers", len(desired))
	return nil
}

// aclPeers is the agent's current peer set, used to rebuild the forwarding
// ACL. Only touched from the connection's message loop goroutine.
var aclPeers = map[string]wireguard.PeerConfig{}

// applyACL rebuilds the forwarding ACL so each peer can only reach its own
// routes. The agent adds no NAT: the LAN must route the VPN pool back here.
func applyACL() {
	peers := make([]wireguard.PeerConfig, 0, len(aclPeers))
	for _, p := range aclPeers {
		peers = append(peers, p)
	}
	if err := wireguard.ApplyForwardACL(*iface, peers); err != nil {
		log.Printf("ERROR: applying forwarding ACL (is iptables installed?): %v", err)
	}
}

func addPeer(pm *wireguard.LocalPeerManager, p agent.PeerConfig) error {
	ipStr := p.AssignedIP
	if ip, _, err := net.ParseCIDR(p.AssignedIP); err == nil {
		ipStr = ip.String()
	}
	hostIP := net.ParseIP(ipStr)
	if hostIP == nil {
		return fmt.Errorf("invalid assigned IP %q", p.AssignedIP)
	}

	cfg := wireguard.PeerConfig{
		PublicKey:   p.PublicKey,
		AssignedIP:  hostIP,
		AllowedIPs:  wireguard.ParseCIDRs(p.AllowedIPs),
		ExcludedIPs: wireguard.ParseCIDRs(p.ExcludedIPs),
	}
	if err := pm.AddPeer(cfg); err != nil {
		return err
	}
	aclPeers[p.PublicKey] = cfg
	return nil
}

func sendAck(ctx context.Context, conn *websocket.Conn, msgID string, opErr error) error {
	var ackPayload agent.AckPayload
	if opErr != nil {
		ackPayload = agent.AckPayload{MsgID: msgID, Success: false, Error: opErr.Error()}
	} else {
		ackPayload = agent.AckPayload{MsgID: msgID, Success: true}
	}
	return wsjson.Write(ctx, conn, agent.Envelope{
		Type:    agent.MsgAck,
		MsgID:   msgID,
		Payload: ackPayload,
	})
}

// setupInterface creates the WireGuard interface if it doesn't exist.
func setupInterface(iface string) error {
	if err := exec.Command("ip", "link", "show", iface).Run(); err != nil {
		// Interface doesn't exist — create it
		if err := exec.Command("modprobe", "wireguard").Run(); err != nil {
			log.Printf("Warning: modprobe wireguard failed (may already be loaded): %v", err)
		}
		if err := exec.Command("ip", "link", "add", iface, "type", "wireguard").Run(); err != nil {
			return fmt.Errorf("creating WireGuard interface %s: %w", iface, err)
		}
		log.Printf("Created WireGuard interface %s", iface)
	}
	// No ACL yet (first start or after a reboot): fail closed until the first
	// sync. An existing chain is kept, so a plain service restart while the
	// core is unreachable doesn't cut off peers still configured in the kernel.
	if exec.Command("iptables", "-n", "-L", "WICKET-"+iface).Run() != nil {
		if err := wireguard.ApplyForwardACL(iface, nil); err != nil {
			log.Printf("ERROR: installing forwarding ACL (is iptables installed?): %v", err)
		}
	}
	if err := exec.Command("ip", "link", "set", iface, "up").Run(); err != nil {
		return fmt.Errorf("bringing up %s: %w", iface, err)
	}
	// Enable IPv4 forwarding now, and persist it across reboots via sysctl.d.
	// Forwarding is filtered per peer by applyACL; no NAT is configured.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644); err != nil {
		log.Printf("Warning: enabling ip_forward: %v", err)
	}
	const sysctlConf = "/etc/sysctl.d/99-wicket-agent.conf"
	if _, err := os.Stat(sysctlConf); err != nil {
		if err := os.WriteFile(sysctlConf, []byte("net.ipv4.ip_forward = 1\n"), 0644); err != nil {
			log.Printf("Warning: persisting ip_forward to %s: %v", sysctlConf, err)
		}
	}
	return nil
}

// decodePayload round-trips through JSON to decode the any payload into T.
func decodePayload[T any](payload any) (T, error) {
	var result T
	b, err := json.Marshal(payload)
	if err != nil {
		return result, err
	}
	return result, json.Unmarshal(b, &result)
}
