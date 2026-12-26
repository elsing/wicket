# Remote Agents

A single-site Wicket deployment manages WireGuard on the same host the core
runs on and never needs this. Run a `wicket-agent` per remote site when you
want a group's devices to land on a different VPN endpoint — for geographic
distribution, HA, or to keep a site's traffic off the core host entirely.

See [architecture.md](architecture.md#remote-agents-internalagent-cmdwicket-agent)
for the wire protocol. This doc covers setting one up.

## 1. Register the agent

In the admin portal: **Agents → Register**. This creates an `Agent` row,
generates its WireGuard keypair server-side, and returns a one-time bearer
token — copy the token now, it's bcrypt-hashed at rest and isn't shown
again. If you lose it, revoke and re-register.

Tokens look like `<agent-id>.<secret>`, so the core checks a single hash
per connection attempt. Tokens issued before this format still work but
cost one bcrypt check per active agent; re-register those agents when
convenient. **Revoking or deleting** an agent drops its live connection
immediately, and its reconnects are refused.

Generating the keypair server-side (rather than letting the agent generate
its own) means the agent's public key — and every device config that
embeds it as an `Endpoint` — stays stable even if you wipe and reinstall
the agent host later. See [Rotating an agent's key](#rotating-an-agents-key)
to change it deliberately.

## 2. Install on the remote host

On the remote machine (needs root, a Linux box with the `wireguard` kernel
module, `NET_ADMIN`, and **`iptables`**; the script refuses to install
without it, see [Access control](#access-control-and-forwarding)):

```bash
curl -fsSL https://your-wicket-server/agent/install.sh -o install-agent.sh
sudo bash install-agent.sh
```

The server URL must be `wss://`: the token goes up and the agent's
WireGuard private key comes down that connection. The agent refuses
`ws://` unless started with `-allow-insecure`. The install script asks
before setting that, and on update adds it to existing `ws://` installs
(with a warning) so they keep running.

Don't pipe directly to `bash` — the script reads prompts from the terminal
(token, WebSocket URL, interface name, listen port), which a pipe breaks.
Pass them as environment variables instead for non-interactive installs:

```bash
AGENT_TOKEN=xxx WICKET_SERVER=wss://your-wicket-server/agent/connect \
  WG_IFACE=wg1 WG_PORT=51820 sudo bash install-agent.sh
```

The script detects the host architecture (amd64, arm64, or 32-bit arm
for older Raspberry Pis), downloads the matching `wicket-agent` binary from
the core (`/agent/download?arch=…`), checks it runs, generates a local
WireGuard keypair as a bootstrap placeholder, and installs a `systemd` unit
that runs it with `Restart=always`.

The token and private key go in `/etc/wicket-agent.env` (mode 600), loaded
via `EnvironmentFile=`, **not** on the command line: process arguments are
readable by every local user through `ps`. That local key is superseded immediately on first
connect: the core sends the agent's *real* (server-generated) private key
in the first `sync` message, and the agent reconfigures its interface with
that instead.

```bash
systemctl status wicket-agent
journalctl -u wicket-agent -f
sudo wicket-agent remove   # uninstall
```

### Updating and reconfiguring

Update the **core first** (each core image carries agent binaries for all
architectures), then re-run the install script on each agent host:

- Answer **Y** to update: the binary is replaced (only if the new one runs)
  and the service restarted; token, key and settings are kept. Installs
  made before the secrets file existed are migrated automatically: the
  token and key are moved from `ExecStart` into `/etc/wicket-agent.env`.
- Answer **n** (or pass `AGENT_TOKEN=…`) to reconfigure: prompts again and
  rewrites the unit.
- A host with a working binary but no service yet (e.g. a hand-built
  binary) keeps that binary and goes straight to configuration.

The connected agent's version is logged on the core (`agent ready …
version`). Images built by CI report `git describe`; local builds report
`dev`.

## 3. Point a group at it

In the admin portal, assign the agent to a group (**Groups → \<group\> →
Agents**). Once assigned, new sessions for that group's devices are pushed
to the agent instead of the local WireGuard interface. If the group also
sets `endpoint_override`, generated client configs point at that endpoint
instead of the core's; otherwise they use the agent's own `endpoint` field
(set when registering the agent).

## Access control and forwarding

Group routes are enforced **on the agent (and core), not by the client**.
The `AllowedIPs` in a client's `.conf` only decide what the client sends
into the tunnel; anyone can edit their own config. What a device can
actually reach is decided by an iptables chain, `WICKET-<iface>`, that
`FORWARD -i <iface>` jumps to first:

- each device may forward only to its own routes (its group's routes, or
  its device-level override); for an *excluded* route, everything except
  that range;
- traffic between VPN clients is dropped;
- everything else is dropped, and a device with no routes can reach only
  the WireGuard host itself.

The chain is rebuilt atomically (`iptables-restore`) on every sync and peer
change, and installed empty (deny all) at agent startup before the first
sync. Each WireGuard peer is given only its own `/32` as AllowedIPs, so a
client cannot send packets from any other source address.

**No NAT** is configured. Traffic leaves the agent host with the client's
VPN address as its source, so:

- **IPv4 forwarding** is required. The agent enables it at startup and
  persists it in `/etc/sysctl.d/99-wicket-agent.conf` (never overwriting an
  existing copy), and logs a warning if either step fails.
- **Return route:** hosts on the agent's LAN must route the agent's VPN pool
  back via the agent host (a static route on your router, or the agent host
  as their default gateway).
- **Replies** to clients are allowed by a `FORWARD -o <iface> … ESTABLISHED,RELATED
  -j ACCEPT` rule the agent adds, so this works even where the FORWARD
  policy is DROP (Docker, ufw). LAN hosts *initiating* connections to VPN
  clients is not allowed by default; add `iptables -A FORWARD -o wg1 -j
  ACCEPT` yourself if you need it.
- IPv6 is not forwarded.

Check the rules with `sudo iptables -L WICKET-wg1 -n -v`. If they're
missing, look for `ERROR: applying forwarding ACL` in `journalctl -u
wicket-agent`.

## Rotating an agent's key

```bash
wicket agent rotate-key --id <agent-id>                       # generate a fresh keypair
wicket agent rotate-key --id <agent-id> --private-key <key>   # import an existing one instead
```

This updates the `Agent` row immediately; the running agent picks up the
new key on its next `sync` (i.e. its next reconnect — no need to touch the
agent host). **After rotating, regenerate configs for every device in
groups that use this agent** — each config has the agent's *old* public
key baked in as the `[Peer] PublicKey` and won't reach the agent until
updated.

The `--private-key` import form exists for migrating an agent that was set
up before server-side key storage existed: register it normally, then
import its already-deployed private key so existing devices don't need new
configs.

## Failure behavior

- If the agent's WebSocket connection drops, it retries every 10s; on
  reconnect the core sends a fresh `sync` with the full current peer list.
- Sessions still expire correctly while disconnected — each peer's expiry is
  a local timer on the agent (seeded from `ExpiresAt` at the time it was
  added), not something that depends on a live connection to the core.
- What happens to *other* peers (no expiry, or one further out) while
  disconnected is controlled by the agent's
  `-keep-peers-on-disconnect` flag: `true` (the default, and what
  `install.sh` sets up) leaves them connected; `false` clears all local
  peers immediately on disconnect, fail-closed instead of fail-open.
- `config.yaml`'s `agent:` section (`core_url`, `token`, `core_timeout`) is
  **not used** by `wicket-agent` — see the note in
  [configuration.md](configuration.md#agent-section). Configure agents via
  the install script, the systemd unit flags and `/etc/wicket-agent.env`
  (`WICKET_AGENT_TOKEN`, `WICKET_AGENT_PRIVATE_KEY`), not the config file.
