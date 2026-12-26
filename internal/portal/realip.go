package portal

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/wicket-vpn/wicket/internal/config"
)

// forwardedHeaders are only honoured from a trusted proxy.
var forwardedHeaders = []string{"X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto"}

// ParseTrustedProxies parses CIDRs or bare IPs; invalid entries are skipped
// (config.Validate rejects them at startup).
func ParseTrustedProxies(entries []string) []*net.IPNet {
	var out []*net.IPNet
	for _, e := range entries {
		if !strings.Contains(e, "/") {
			if ip := net.ParseIP(e); ip != nil && ip.To4() != nil {
				e += "/32"
			} else {
				e += "/128"
			}
		}
		if _, n, err := net.ParseCIDR(e); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func trusted(ip net.IP, proxies []*net.IPNet) bool {
	for _, n := range proxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

var warnUntrusted sync.Once

// RealIP replaces r.RemoteAddr with the client IP from X-Forwarded-For /
// X-Real-IP, but only when the direct peer is a trusted proxy. From anyone
// else the forwarded headers are stripped, so they can't spoof rate limits,
// audit IPs or OIDC callback hosts.
func RealIP(proxies []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer := net.ParseIP(ClientIP(r))
			if peer == nil || !trusted(peer, proxies) {
				if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
					warnUntrusted.Do(func() {
						log.Printf("wicket: ignoring X-Forwarded-For/X-Real-IP from untrusted %s; add your reverse proxy to server.trusted_proxies", peer)
					})
				}
				for _, h := range forwardedHeaders {
					r.Header.Del(h)
				}
				next.ServeHTTP(w, r)
				return
			}
			// Walk X-Forwarded-For right to left; the first hop that isn't one
			// of our proxies is the client (left entries are client-controlled).
			client := ""
			hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
			for i := len(hops) - 1; i >= 0; i-- {
				ip := net.ParseIP(strings.TrimSpace(hops[i]))
				if ip == nil {
					break
				}
				client = ip.String()
				if !trusted(ip, proxies) {
					break
				}
			}
			if client == "" {
				if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
					client = ip.String()
				}
			}
			if client != "" {
				r.RemoteAddr = net.JoinHostPort(client, "0")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ClientIP returns the client IP. Use after RealIP.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// SecurityHeaders sets a CSP (first-party scripts/styles only, no framing) and
// basic hardening headers. ponytail: 'unsafe-inline' is needed for the inline
// onclick handlers and theme script; move those into the .js files to drop it.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "+
			"style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// CrossOriginProtection rejects cross-site state-changing requests (CSRF)
// using Go's built-in Sec-Fetch-Site / Origin check. GET/HEAD/OPTIONS pass,
// so OIDC callbacks and agent WebSockets are unaffected. The portals'
// external URLs are trusted too, for proxies that rewrite Host.
func CrossOriginProtection(cfg *config.Config) func(http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	for _, o := range cfg.ExternalOrigins() {
		if err := cop.AddTrustedOrigin(o.String()); err != nil {
			log.Printf("wicket: ignoring external URL %s for CSRF trust: %v", o, err)
		}
	}
	return cop.Handler
}
