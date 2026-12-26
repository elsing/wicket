package wireguard

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// Forwarding ACL: WireGuard AllowedIPs in a client's .conf only decide what the
// client *routes* into the tunnel; a client can edit them. The real access
// boundary is this iptables chain, which lets each peer forward only to its own
// routes and drops peer-to-peer traffic.
//
// Chain layout (WICKET-<iface>, jumped to from FORWARD -i <iface>):
//
//	ESTABLISHED,RELATED → ACCEPT
//	-o <iface>          → DROP      (no client-to-client)
//	per peer: -s ip -d excluded → DROP, -s ip -d route → ACCEPT,
//	          -s ip → ACCEPT if the peer has excluded routes (full tunnel minus exclusions)
//	everything else     → DROP
//
// ponytail: one rule per peer×route, rebuilt in full each time. Fine for
// hundreds of devices; switch to ipset per group if it gets into the thousands.

func aclChain(iface string) string { return "WICKET-" + iface }

// forwardRules renders the iptables-restore input for the ACL chain.
func forwardRules(iface string, peers []PeerConfig) string {
	chain := aclChain(iface)
	var b strings.Builder
	fmt.Fprintf(&b, "*filter\n:%s - [0:0]\n", chain)
	fmt.Fprintf(&b, "-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n", chain)
	fmt.Fprintf(&b, "-A %s -o %s -j DROP\n", chain, iface)
	for _, p := range peers {
		ip := p.AssignedIP.To4()
		if ip == nil {
			continue
		}
		src := ip.String() + "/32"
		for _, n := range p.ExcludedIPs {
			if n.IP.To4() != nil {
				fmt.Fprintf(&b, "-A %s -s %s -d %s -j DROP\n", chain, src, aclCIDR(n))
			}
		}
		for _, n := range p.AllowedIPs {
			if n.IP.To4() != nil {
				fmt.Fprintf(&b, "-A %s -s %s -d %s -j ACCEPT\n", chain, src, aclCIDR(n))
			}
		}
		if len(p.ExcludedIPs) > 0 {
			fmt.Fprintf(&b, "-A %s -s %s -j ACCEPT\n", chain, src)
		}
	}
	fmt.Fprintf(&b, "-A %s -j DROP\nCOMMIT\n", chain)
	return b.String()
}

// ApplyForwardACL atomically replaces the ACL chain for iface and makes sure
// FORWARD jumps to it first. Peers not listed can forward nothing.
func ApplyForwardACL(iface string, peers []PeerConfig) error {
	cmd := exec.Command("iptables-restore", "--noflush")
	cmd.Stdin = strings.NewReader(forwardRules(iface, peers))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("iptables-restore: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Jump into the ACL for traffic from clients, and let replies back to
	// clients through even where the FORWARD policy is DROP.
	for _, rule := range [][]string{
		{"FORWARD", "-i", iface, "-j", aclChain(iface)},
		{"FORWARD", "-o", iface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
	} {
		if exec.Command("iptables", append([]string{"-C"}, rule...)...).Run() == nil {
			continue
		}
		args := append([]string{"-I", rule[0], "1"}, rule[1:]...)
		if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("iptables %v: %w: %s", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// ParseCIDRs parses CIDR strings, skipping invalid entries.
func ParseCIDRs(cidrs []string) []net.IPNet {
	out := make([]net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, *n)
		}
	}
	return out
}

func aclCIDR(n net.IPNet) string {
	n = normaliseIPNet(n)
	return n.String()
}
