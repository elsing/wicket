package portal

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRealIP(t *testing.T) {
	proxies := ParseTrustedProxies([]string{"10.0.0.5", "172.16.0.0/12"})
	cases := []struct{ remote, xff, host, want, wantHost string }{
		// direct client spoofing headers: ignored and stripped
		{"203.0.113.9:1234", "1.2.3.4", "evil.example", "203.0.113.9", ""},
		// via trusted proxy
		{"10.0.0.5:1234", "198.51.100.7", "", "198.51.100.7", ""},
		// client-supplied spoofed hop on the left is skipped
		{"10.0.0.5:1234", "1.2.3.4, 198.51.100.7", "vpn.example", "198.51.100.7", "vpn.example"},
		// chain of trusted proxies
		{"10.0.0.5:1234", "198.51.100.7, 172.16.3.3", "", "198.51.100.7", ""},
	}
	for _, c := range cases {
		var got, gotHost string
		h := RealIP(proxies)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, gotHost = ClientIP(r), r.Header.Get("X-Forwarded-Host")
		}))
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("X-Forwarded-For", c.xff)
		if c.host != "" {
			r.Header.Set("X-Forwarded-Host", c.host)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got != c.want || gotHost != c.wantHost {
			t.Errorf("remote=%s xff=%q: got %s host=%q, want %s host=%q", c.remote, c.xff, got, gotHost, c.want, c.wantHost)
		}
	}
}
