package wireguard

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestForwardRules(t *testing.T) {
	got := forwardRules("wg1", []PeerConfig{
		{AssignedIP: net.ParseIP("10.10.0.2"), AllowedIPs: ParseCIDRs([]string{"192.168.1.0/24", "::/0"})},
		{AssignedIP: net.ParseIP("10.10.0.3"), ExcludedIPs: ParseCIDRs([]string{"10.0.0.0/8"})},
	})
	want := `*filter
:WICKET-wg1 - [0:0]
-A WICKET-wg1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A WICKET-wg1 -o wg1 -j DROP
-A WICKET-wg1 -s 10.10.0.2/32 -d 192.168.1.0/24 -j ACCEPT
-A WICKET-wg1 -s 10.10.0.3/32 -d 10.0.0.0/8 -j DROP
-A WICKET-wg1 -s 10.10.0.3/32 -j ACCEPT
-A WICKET-wg1 -j DROP
COMMIT
`
	if got != want {
		t.Fatalf("rules mismatch:\n%s", got)
	}
	if strings.Contains(got, "::") {
		t.Fatal("IPv6 route leaked into iptables rules")
	}
}

// TestApplyForwardACLIntegration runs the real iptables. Needs root/NET_ADMIN:
// set WICKET_TEST_IPTABLES=1 (CI runs it with sudo; locally use a container).
func TestApplyForwardACLIntegration(t *testing.T) {
	if os.Getenv("WICKET_TEST_IPTABLES") == "" {
		t.Skip("WICKET_TEST_IPTABLES not set")
	}
	const iface = "wgtest0"
	t.Cleanup(func() {
		exec.Command("iptables", "-D", "FORWARD", "-i", iface, "-j", aclChain(iface)).Run()
		exec.Command("iptables", "-D", "FORWARD", "-o", iface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT").Run()
		exec.Command("iptables", "-F", aclChain(iface)).Run()
		exec.Command("iptables", "-X", aclChain(iface)).Run()
	})
	peer := PeerConfig{AssignedIP: net.ParseIP("10.10.0.2"), AllowedIPs: ParseCIDRs([]string{"192.168.1.0/24"})}

	// Apply twice: must be idempotent (one jump, chain replaced not appended).
	for i := 0; i < 2; i++ {
		if err := ApplyForwardACL(iface, []PeerConfig{peer}); err != nil {
			t.Fatal(err)
		}
	}
	out, _ := exec.Command("iptables", "-S").CombinedOutput()
	rules := string(out)
	for want, n := range map[string]int{
		"-A FORWARD -i wgtest0 -j WICKET-wgtest0":                                    1,
		"-A WICKET-wgtest0 -s 10.10.0.2/32 -d 192.168.1.0/24 -j ACCEPT":              1,
		"-A WICKET-wgtest0 -j DROP":                                                  1,
		"-A FORWARD -o wgtest0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT": 1,
	} {
		if got := strings.Count(rules, want); got != n {
			t.Errorf("%q appears %d times, want %d\n%s", want, got, n, rules)
		}
	}

	// Removing the peer must remove its rule.
	if err := ApplyForwardACL(iface, nil); err != nil {
		t.Fatal(err)
	}
	out, _ = exec.Command("iptables", "-S", aclChain(iface)).CombinedOutput()
	if strings.Contains(string(out), "10.10.0.2") {
		t.Errorf("stale peer rule after removal:\n%s", out)
	}
}
