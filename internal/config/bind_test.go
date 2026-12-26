package config

import "testing"

func TestCheckPrivateBind(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:9090":   true,
		"localhost:9090":   true,
		"10.10.0.1:9090":   true, // VPN address
		"[::1]:9090":       true,
		"0.0.0.0:9090":     false,
		":9090":            false,
		"[::]:9090":        false,
		"203.0.113.5:9090": false,
		"9090":             false,
	} {
		if err := checkPrivateBind(addr); (err == nil) != ok {
			t.Errorf("checkPrivateBind(%q) err=%v, want ok=%v", addr, err, ok)
		}
	}
}
