package wireguard

import (
	"net"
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
