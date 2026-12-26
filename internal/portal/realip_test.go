package portal

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wicket-vpn/wicket/internal/config"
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

func TestSafeNext(t *testing.T) {
	for next, want := range map[string]bool{
		"/devices/new":         true,
		"/?tab=1":              true,
		"":                     false,
		"//evil.example":       false,
		"/\\evil.example":      false,
		"https://evil.example": false,
		"devices":              false,
	} {
		if got := SafeNext(next); got != want {
			t.Errorf("SafeNext(%q) = %v, want %v", next, got, want)
		}
	}
}

func TestCrossOriginProtection(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.ExternalURL = "https://vpn.example.com"
	h := CrossOriginProtection(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	cases := []struct {
		method, origin, fetchSite string
		want                      int
	}{
		{"POST", "https://evil.example", "cross-site", http.StatusForbidden},
		{"POST", "https://sibling.example.com", "same-site", http.StatusForbidden}, // sibling subdomain
		{"POST", "https://vpn.example.com", "same-origin", http.StatusOK},
		{"POST", "https://vpn.example.com", "", http.StatusOK}, // trusted external URL, proxy rewrote Host
		{"GET", "https://evil.example", "cross-site", http.StatusOK},
		{"POST", "", "", http.StatusOK}, // non-browser client
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://internal:8080/sessions", nil)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", c.fetchSite)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("%s origin=%q site=%q: got %d, want %d", c.method, c.origin, c.fetchSite, rec.Code, c.want)
		}
	}
}
