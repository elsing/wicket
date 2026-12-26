# Configuration

The full set of keys, with inline comments, lives in
[`config.example.yaml`](../config.example.yaml) — copy it to `config.yaml`
and edit. This doc explains the parts that aren't self-evident from the
comments: precedence, validation, and how sections relate to each other.

Loading happens in `internal/config/config.go`: `Load()` reads the YAML
(rejecting unknown keys — `KnownFields(true)`, to catch typos), applies
environment variable overrides, then calls `Validate()`. A misconfigured
server fails to start with a specific error rather than running degraded.

## Secrets: environment variables always win

Every secret field can be set in `config.yaml`, but **shouldn't be** if the
file is version-controlled or shared. Setting the corresponding environment
variable always overrides whatever is in the file:

| Env var | Overrides |
|---|---|
| `WICKET_WG_PRIVATE_KEY` | `wireguard.private_key` |
| `WICKET_OIDC_CLIENT_ID` | `oidc.client_id` |
| `WICKET_OIDC_CLIENT_SECRET` | `oidc.client_secret` |
| `WICKET_PUBLIC_SESSION_SECRET` | `public.session_secret` |
| `WICKET_ADMIN_HMAC_SECRET` | `admin.hmac_secret` |
| `WICKET_ADMIN_SESSION_SECRET` | `admin.session_secret` |
| `WICKET_SMTP_PASSWORD` | `smtp.password` |
| `WICKET_AGENT_TOKEN` | `agent.token` (only relevant when running `wicket-agent`) |

`public.session_secret`, `admin.hmac_secret`, and `admin.session_secret` must
be at least 32 bytes — `Validate()` rejects shorter values. Generate them with
`openssl rand -hex 32`.

## Behind a reverse proxy: `server.trusted_proxies`

Wicket uses the client IP for rate limiting (including the local-admin
login limit), audit logs, and OIDC callback URLs (`X-Forwarded-Host` /
`-Proto`). Forwarded headers are honoured **only** from addresses listed in
`server.trusted_proxies`; from anyone else they're stripped, so a client
connecting directly can't spoof its IP or host.

List the IP (or CIDR) your proxy connects to Wicket *from*, as Wicket sees
it: `127.0.0.1` for a proxy on the same host, the Docker bridge range for a
containerised proxy, the tunnel address for a remote one. If it's wrong,
Wicket logs `ignoring X-Forwarded-For/X-Real-IP from untrusted <ip>` once
at startup traffic, and every user appears as the proxy's IP (so all of
them share one rate-limit bucket). With several proxies in a chain, list
them all: the client is the rightmost `X-Forwarded-For` hop that isn't a
trusted proxy.

## Access control

Group routes are enforced on the server by a per-device iptables chain
(`WICKET-<interface>`), rebuilt on every reconcile pass and immediately
after route changes. A client's `.conf` `AllowedIPs` only affects what it
routes into the tunnel; editing it gains nothing. VPN clients can't reach
each other. Agents enforce the same rules on their own hosts; see
[agents.md](agents.md#access-control-and-forwarding).

What the ACL does **not** cover is the Wicket host itself (`INPUT`):
every VPN client can reach services listening on the server's VPN address,
the admin portal included if `admin.bind_addr` is that address. Bind
anything that VPN users shouldn't reach to `127.0.0.1`.

## Disabling users

**Users → Disable** in the admin portal immediately revokes all of the
user's VPN sessions, blocks portal and admin logins, and stops auto-renew
and always-connected sessions from being restored. Logging in through the
IdP doesn't re-enable the account; only **Enable** does. Disable users here
as well as in the IdP: disabling them only in the IdP leaves existing VPN
sessions running until they expire.

## Browser protections

Both portals:

- reject cross-site state-changing requests (CSRF), using Go's
  `http.CrossOriginProtection` (`Sec-Fetch-Site` / `Origin` checks).
  Requests from sibling subdomains are rejected too, which `SameSite`
  cookies alone don't cover;
- accept browser WebSockets only from their own host or the configured
  `server.external_url` / `admin.external_url`;
- send a Content-Security-Policy that allows first-party scripts only
  (htmx and qrcodejs are served from `/static`, not a CDN), plus
  `X-Frame-Options: DENY`.

If your proxy rewrites the `Host` header, make sure `external_url`s match
what browsers use, or POSTs will be rejected with 403.

## Admin portal is intentionally locked down

`admin.bind_addr` must be a loopback or private address (`127.0.0.1`,
`localhost`, `::1`, or an RFC 1918 address such as the VPN address).
`0.0.0.0`, `[::]`, a bare `:9090` and public IPs are rejected at startup —
the admin portal must only ever be reachable from the host or
over the VPN itself, never the public internet. If you need remote admin
access, put it behind the VPN (a group with `is_public: true` covers this)
or an SSH tunnel, not a public reverse-proxy route.

`admin.external_url` and `admin.hmac_secret` exist because the admin portal
has its *own* OIDC callback (separate from the public portal's), and signs
its own session cookies independently — compromising one portal's session
secret doesn't compromise the other.

## WireGuard section

- `wireguard.interface` defaults to `wg1` (not `wg0`) specifically to avoid
  colliding with an interface a host might already have for other purposes.
- `wireguard.endpoint` is what's written into generated client `.conf` files
  as `Endpoint = `. It must include the port and have no scheme
  (`vpn.example.com:51820`, not `https://...`).
- A **group** can override the endpoint clients are told to use
  (`groups.endpoint_override` in the admin UI) — useful when a group's
  devices should connect to a specific remote agent's public endpoint
  instead of the core's.
- On startup, the core calls `wireguard.EnsureInterface` to create/fix the
  interface and address before doing anything else — config changes to
  `wireguard.address` self-heal on next restart, no manual `ip addr` needed.

## Agent section

> **Note:** `wicket-agent` does not currently read `config.yaml` — it's
> configured entirely by CLI flags. The `agent:` section here (`core_url`,
> `token`, `core_timeout`, the nested `wireguard` override) is parsed but
> unused by either binary. See [agents.md](agents.md) for how agents are
> actually configured, and `config.example.yaml` if you're auditing this
> further.

## Security section

`security.rate_limit_*` and `security.max_login_attempts` /
`login_block_duration` apply to the **public** portal's login/auth endpoints
only — they're brute-force protection in front of OIDC, not a general API
rate limiter. `allow_portal_session_extension` controls whether a still-valid
portal session can extend a VPN session without forcing a full OIDC
re-auth. Turned off, **Extend** only works within 5 minutes of logging in;
otherwise the portal sends the user to log in again first. It also stops
auto-renew on login.

## Metrics section

`metrics.sample_interval` controls how often the reconciler polls `wgctrl`
for per-peer stats; `metrics.retention_days` controls how long
`metric_snapshots` rows are kept before the reconciler prunes them. There's
no separate metrics database — it's the same Postgres instance.
