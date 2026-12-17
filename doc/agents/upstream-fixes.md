# Upstream Issue Fixes — post-1.10.87

Fixes identified by reviewing fatedier/frp open issues and recently closed issues.
Work on branch `meobaka`. Commit after each fix (one commit per section).

## Status

Already done (committed today, 2026-12-17):
- **#5647 QUIC peer auth** — `79d2c931` (derived ECDSA key from secretKey via HKDF)
- **#5647 KCP encryption** — `1b0c93ba` (AES-256-GCM BlockCrypt from secretKey via HKDF)

Remaining, in order of priority:

---

## Fix 1 — Heartbeat comment corrections (issue #5526)

**Why it matters:** The misleading comments make users set `transport.heartbeatTimeout = 90`
while tcpMux is on (the default). That kicks every client after 90 s because tcpMux uses its
own keepalive and sets heartbeatTimeout = -1 by default.

Three files need changes:

### `examples/frps_example.toml` — line 48

Current:
```
# Heartbeat timeout (seconds). Default 90. Negative = disabled.
# transport.heartbeatTimeout = 90
```
Replace with:
```
# Heartbeat timeout (seconds). Default 90 when tcpMux = false; -1 (disabled) when tcpMux = true.
# Do not uncomment this while tcpMux is on (the default) — it will kick clients after 90 s.
# transport.heartbeatTimeout = 90
```

### `conf/frps_full_example.toml` — line 26

Current:
```
# Heartbeat configure, it's not recommended to modify the default value
# The default value of heartbeatTimeout is 90. Set negative value to disable it.
# transport.heartbeatTimeout = 90
```
Replace with:
```
# Heartbeat configure, it's not recommended to modify the default value.
# The default of heartbeatTimeout is 90 when tcpMux = false; -1 (disabled) when tcpMux = true.
# Do not set this while tcpMux is on (the default) — it will kick clients on timeout.
# transport.heartbeatTimeout = 90
```

### `conf/frpc_full_example.toml` — line 160

Current:
```
# Heartbeat configure, it's not recommended to modify the default value.
# The default value of heartbeatInterval is 10 and heartbeatTimeout is 90. Set negative value
# to disable it.
# transport.heartbeatInterval = 30
# transport.heartbeatTimeout = 90
```
Replace with:
```
# Heartbeat configure, it's not recommended to modify the default value.
# When tcpMux = true (default): heartbeatInterval = -1, heartbeatTimeout = -1 (disabled; tcpMux handles keepalive).
# When tcpMux = false: heartbeatInterval = 30, heartbeatTimeout = 90.
# transport.heartbeatInterval = 30
# transport.heartbeatTimeout = 90
```

**Suggested commit message:**
```
docs: correct heartbeat default comments in example configs (#5526)

The old comments said "Default 90" without mentioning that tcpMux
(the default) sets heartbeatTimeout to -1. Uncommenting the line
while tcpMux is on causes frps to kick every client on timeout.
Also corrects the frpc comment that wrongly said heartbeatInterval
defaults to 10; it defaults to 30 (or -1 with tcpMux).

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
```

---

## Fix 2 — Wrong texts in dashboard and example configs (task A leftovers)

Three texts found during the README review pass that were not fixed then.

### 2a. `web/frpc/src/views/ClientSettings.vue` — line 205

Current:
```js
{ label: 'v1 (default)', value: 'v1' },
```
Change to:
```js
{ label: 'v1', value: 'v1' },
```
(The fork defaults `wireProtocol` to `v2`, not `v1`. Check `pkg/config/v1/client.go` to confirm default before changing.)

Actually confirm: grep `WireProtocol` in `pkg/config/v1/client.go`. If the default is `v2`, also add `(default)` to the v2 entry instead:
```js
{ label: 'v1', value: 'v1' },
{ label: 'v2 (default)', value: 'v2' },
```

### 2b. `web/frpc/src/views/ClientSettings.vue` — line 308

Current:
```js
ElMessage.success('Saved. Reload the client for it to take effect.')
```
Change to:
```js
ElMessage.success('Saved. Restart frpc for it to take effect.')
```

### 2c. `examples/frpc_example.toml` and `conf/frpc_full_example.toml` — poolCount comment

Check `pkg/config/v1/client.go` for the actual default of `transport.poolCount`.
Both example files have `transport.poolCount = 5` with no comment clarifying the default is 0.
Add a comment: `# Default: 0 (no pre-created work connections). 5 is a reasonable value.`

After the web change, rebuild the web asset: `make web` then `make build`.

**Suggested commit message:**
```
fix: correct wireProtocol default label and restart message in frpc dashboard

The Settings page showed "v1 (default)" but the fork defaults to v2.
The save-success message said "Reload" but frpc must be restarted.
Also clarified the poolCount default (0) in the example configs.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
```

---

## Fix 3 — Disable MPTCP by default (issue #5587 / #5593)

**Why it matters:** Go 1.21+ silently upgrades TCP listeners to MPTCP on kernels that support
it (e.g. this VM: kernel 7.0.0, `net.mptcp.enabled=1`). frpc connections hang on kernels
without MPTCP support (OpenWrt 5.4 aarch64, old Debian, etc.). The user's frps servers run
Windows Server 2012 R2 and are unaffected, but Linux users of distributed frpc binaries are.

**Fix:** add one `//go:debug` directive per main package. This sets the GODEBUG default baked
into the binary (same as `godebug.SetDefault`; works from Go 1.21+).

`cmd/frps/main.go` — after the `package main` line, add:
```go
//go:debug multipathtcp=0
```

`cmd/frpc/main.go` — same.

**Verify:** `go build ./cmd/frps && go run -v ./cmd/frps 2>&1 | head` will show
`GODEBUG=multipathtcp=0`. Or: build, run frps, `ss -tlnp` should show `tcp` not `mptcp`.
Actually the cleaner check: `objdump -s -j .rodata bin/frps | grep -a multipathtcp`.

**Suggested commit message:**
```
fix: disable MPTCP listeners in frps and frpc binaries (#5587)

Go 1.21+ opts TCP sockets into MPTCP on supporting kernels, breaking
connections from clients on older kernels (e.g. OpenWrt 5.4 aarch64,
kernel < 5.6). Add //go:debug multipathtcp=0 to both main packages
so distributed binaries behave like plain TCP everywhere.

The user's own Windows Server 2012 R2 frps is unaffected; this fix
protects Linux frpc users who connect to third-party frps instances.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
```

---

## Fix 4 — Document KCP multi-IP limitation (#5620)

**Why it matters:** kcp-go v5.6.73 (pulled in by the v0.72.1 merge) drops reply packets whose
source IP differs from the dialed IP. KCP fails silently when frps listens on `0.0.0.0` and the
OS picks a reply interface with a different IP. Reproduced: frpc dial `127.0.0.2`, frps bind
`0.0.0.0` → KCP hangs; QUIC and TCP work fine.

Upstream will not fix this (kcp-go behaviour). Add a warning comment near `kcpBindPort` in both
example configs so operators know to work around it.

### `examples/frps_example.toml` — near line 11 (kcpBindPort)

Current:
```toml
# UDP port for the KCP protocol (may match bindPort). Omit = disable KCP.
# kcpBindPort = 7000
```
Change to:
```toml
# UDP port for the KCP protocol (may match bindPort). Omit = disable KCP.
# Note: KCP clients must dial the specific IP frps answers from, not 0.0.0.0.
# If frps is multi-homed, set bindAddr to the specific IP, or use QUIC instead.
# kcpBindPort = 7000
```

### `conf/frps_full_example.toml` — near line 9 (kcpBindPort)

Same addition (adapt to surrounding style).

**Suggested commit message:**
```
docs: warn about KCP multi-IP limitation in example configs (#5620)

kcp-go v5.6.73 drops reply packets whose source IP differs from the
dialed IP. KCP fails silently when frps is multi-homed and the OS
routes replies through a different interface. Upstream will not fix.
Workaround: set frps bindAddr to the specific IP, or switch to QUIC.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
```

---

## Fix 5 — Port upstream commit 3df5f2f2: QUIC single-stack UDP connector

**What it does:** Upstream refactored `client/connector.go` to split QUIC into a dedicated
`quicConnector` that resolves the target address, binds a matching single-stack `udp4` or
`udp6` local socket, and dials via `quic.Transport`. This avoids dual-stack sockets which can
cause routing issues. The commit also adds 500+ lines of tests.

**Current state in the fork:** `client/connector.go` has QUIC inline in `defaultConnectorImpl`
using `quic.DialAddr` with no explicit local socket.

**How to port:** Read the upstream diff carefully (`git show 3df5f2f2`), then apply it to the
fork's connector.go. Be aware:
- The fork may have its own changes to connector.go — diff before applying.
- The new `quicConnector` struct and `listenSingleStackUDP` helper can be lifted directly.
- The existing `defaultConnectorImpl.Open()` QUIC branch (`if strings.EqualFold(..., "quic")`)
  is replaced by the new `quicConnector`.
- Port the unit tests to `client/connector_test.go` and `client/connector_unix_test.go`.

**Priority:** Medium. The main practical benefit is correct IPv4/IPv6 handling and cleaner
cancellation. It is not a user-visible bug for the typical single-IP deployment.

**Suggested commit message:**
```
fix(client): bind single-stack UDP socket for QUIC connector (#5670)

Port upstream commit 3df5f2f2: split QUIC transport into a dedicated
quicConnector that resolves the frps address, binds a matching udp4 or
udp6 local socket, and dials via quic.Transport with proper cancellation
and cleanup. Avoids dual-stack socket routing issues on multi-homed hosts.

Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>
```

---

## Notes

**Not needed (already in example configs):**
- `auth.additionalScopes = ["NewWorkConns"]` (#5632) — already a commented example at
  `conf/frps_full_example.toml:117` and `conf/frpc_full_example.toml:32`. No code change needed.

**Not needed for OIDC users (#5532):**
- TLS is on by default in the fork, so the empty v2 key with OIDC is not exposed over the wire.

**govulncheck not yet run:**
- Run `govulncheck ./...` to find any Go CVEs in current deps. The Go 1.26.12 release binary is
  safe per CVE-2026-98432 (go1.26.10+ fixes it), but dep CVEs are unverified.

**Environment:**
```sh
export PATH=$HOME/.local/go/bin:$HOME/go/bin:$HOME/.local/node/bin:$HOME/.local/bin:$PATH
# build: make build
# web:   make web  (then make build to embed)
# test:  make test
```
