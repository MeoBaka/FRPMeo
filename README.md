# frp (customized fork — MeoBaka)

> This is a **customized fork** of frp (fast reverse proxy).
> For all the original documentation, architecture, and standard frp features, see the main repo:
>
> ### https://github.com/fatedier/frp
>
> This README **only describes the parts that were added/changed** compared to the original frp. Everything else
> (tcp, udp, http, https, tcpmux, stcp, sudp, xtcp, plugins, the basic dashboard, general
> installation…) works exactly like the original — read the documentation at the link above. The
> [overview](#overview--proxy-types-and-transports) lists the original types too, to show where the new
> ones fit.

**Fork version:** `1.10.87.0.72.1.13 [DEV]` · **Branch:** `meobaka` (fork 1.10, merged with upstream v0.72.1)

---

## Summary of changes

| Category | Change |
|---|---|
| New types | `xudp`, `xtcp+xudp`, `tcp+udp`, `stcp+sudp`, `mc` (Minecraft Java host routing, issue [#5390](https://github.com/fatedier/frp/issues/5390)), `pe` (Minecraft Bedrock host routing) ([section 1](#1-new-types)) |
| P2P | Open P2P tunnels, those of `xtcp` included, **keep working while frps is down**, and their traffic is counted on the frps dashboard |
| Security | Default `transport.wireProtocol` switched **v1 → v2** (v1 kept as an option) |
| Security | Per-proxy **secure access**: visitors present a key (link, sign-in prompt, HTTP header/form/JSON, bearer token or first line) before frps forwards anything; allowed/trusted IP lists; anti-spam bans ([section 7](#7-secure-access--lock-a-proxy-behind-a-key)) |
| Security | Native **firewall** on frps: allow/deny rules by IP, CIDR or domain and port, plus an optional blacklist provider (FRPControl or any HTTP API), managed from the frps dashboard ([section 8](#8-firewall--rules-and-a-blacklist-provider)) |
| Security | Dashboards can be limited to a list of addresses and ban whoever keeps guessing the password ([section 9](#9-other-settings-only-this-fork-has)) |
| Limits | A bandwidth ceiling per proxy on frps that no client can raise ([section 9](#9-other-settings-only-this-fork-has)) |
| Bug fix | Reconnect getting stuck after `i/o deadline reached` on v2 (issue [#5355](https://github.com/fatedier/frp/issues/5355)) |
| Dashboard | frpc admin API + Vue UI with full support for the new types, and a page for the client's own settings ([section 4](#4-dashboard)) |
| Examples | `examples/frpc_example.toml`, `examples/frps_example.toml` (fully commented) |

---

## Overview — proxy types and transports

This version has **14 proxy types**, 8 from the original frp and 6 added by this fork, and
**5 transports** between frpc and frps. Every type works over every transport.

### Proxy types

**From the original frp (8):**

| Type | Used for | How users get in | Notes |
|---|---|---|---|
| `tcp` | A TCP port | Public port on frps | |
| `udp` | A UDP port | Public port on frps | |
| `http` | Web sites over HTTP | `vhostHTTPPort` of frps | Routed by domain or subdomain, and by path |
| `https` | Web sites over HTTPS | `vhostHTTPSPort` of frps | Routed by domain. frps passes the TLS on unopened: it ends at your web server, or at frpc with the `https2http` plugin |
| `tcpmux` | Many TCP services on one port | `tcpmuxHTTPConnectPort` of frps | Routed by host, for clients that can send HTTP CONNECT |
| `stcp` | Private TCP | Visitor, relayed by frps | Opens no public port |
| `sudp` | Private UDP | Visitor, relayed by frps | Opens no public port |
| `xtcp` | P2P TCP | Visitor, straight to the other frpc | NAT hole punching; `fallbackTo` names an `stcp` visitor to use when it fails |

**Added by this fork (6)**, described in [section 1](#1-new-types):

| Type | Used for | How users get in | Notes |
|---|---|---|---|
| `xudp` | P2P UDP | Visitor, straight to the other frpc | NAT hole punching, low latency; no fallback |
| `xtcp+xudp` | P2P TCP and UDP, e.g. Remote Desktop | Visitor, straight to the other frpc | One hole for both, **falls back to frps by itself** on a difficult NAT |
| `tcp+udp` | TCP and UDP on the same port | Public port on frps | One proxy instead of two |
| `stcp+sudp` | Private TCP and UDP | Visitor, relayed by frps | One proxy and one visitor instead of two of each |
| `mc` | Many Minecraft Java servers on one port | Public TCP port on frps | Routed by the address the player typed |
| `pe` | Many Minecraft Bedrock servers on one port | Public UDP port on frps | Routed by the address the player typed; the router runs on frpc |

"Visitor" means that the machine getting in runs frpc too, with a `[[visitors]]` entry of the same type
and the same `secretKey`.

### Transports

`transport.protocol` on frpc selects how it connects to frps. This has nothing to do with the proxy type.

| Protocol | Over | frps needs | Notes |
|---|---|---|---|
| `tcp` | TCP | `bindPort` | The default |
| `kcp` | UDP | `kcpBindPort` | Faster than TCP on a network that loses packets, for some extra bandwidth |
| `quic` | UDP | `quicBindPort` | Has TLS and multiplexing of its own, so `tcpMux` does not apply |
| `websocket` | TCP | `bindPort` | Gets through HTTP proxies and CDNs |
| `wss` | TCP | `bindPort`, behind something that ends the TLS | Looks like ordinary HTTPS on the way. **frps does not accept it directly**: put a CDN, a reverse proxy or frpc's `https2http` plugin in front |

With `kcp` and `quic`, `serverPort` on frpc is that UDP port, which may have the same number as `bindPort`.
All but `quic` carry everything over one connection through `transport.tcpMux`, on by default and the same on
both sides.

P2P visitors (`xtcp`, `xudp`, `xtcp+xudp`) also have a `protocol`, either `quic` (the default) or `kcp`. That
one is for the tunnel between the two frpc, whatever `transport.protocol` is.

---

## 1. New types

All the types below are **real types** — fully registered on both frpc and frps, so frps has to be this fork
too: the original one refuses them with `unknown proxy type`. `xtcp+xudp`, `tcp+udp` and `stcp+sudp` merge
**TCP+UDP into a single proxy** (shown as exactly **1 proxy** on the dashboard, not "sugar" that silently
splits into multiple proxies); `xudp` is for UDP alone; `mc` and `pe` add **Minecraft host-based routing**.

**Open P2P tunnels outlive frps.** frps is only needed to punch the hole. While it is down or restarting, the
visitors of `xudp`, `xtcp+xudp` and `xtcp` keep their tunnel and keep accepting new connections through it.

### `xudp` — P2P UDP NAT hole punching

The UDP counterpart of `xtcp`: the two machines punch through NAT themselves and then transfer **UDP**
directly (P2P), without going through frps. It has both a **proxy** (provider side) and a **visitor** (accessor side).

```toml
# Provider side (frpc)
[[proxies]]
name = "game-udp"
type = "xudp"
secretKey = "KEY"
localIP = "127.0.0.1"
localPort = 27015

# Accessor side (another frpc)
[[visitors]]
name = "game-udp-visitor"
type = "xudp"
serverName = "game-udp"
secretKey = "KEY"
bindAddr = "127.0.0.1"
bindPort = 27015
protocol = "quic"     # "quic" (default) or "kcp" — reliable tunnel over the UDP hole
```

> Unlike `xtcp`: `xudp` **has no** `fallbackTo`. Where a hole may not be possible, use `xtcp+xudp`, which
> falls back to frps by itself.

### `xtcp+xudp` — combine TCP + UDP over **a single NAT hole** (tailscale-style)

One proxy carries **both TCP and UDP** to the local service over **the same NAT hole**. Each
stream on the tunnel is tagged with a 1-byte marker (0x01 = TCP, 0x02 = UDP) for routing. **Perfect
for Remote Desktop** (RDP uses TCP 3389 + UDP 3389 for smoothness).

**Built-in AUTO-FALLBACK:** it tries P2P hole punching first; if `fallbackTimeoutMs`
(default 1000ms) is exceeded without punching through (difficult NAT / symmetric /
CGNAT), it **automatically switches to relay via frps** (like `stcp+sudp`) — for **both TCP and
UDP**, with no extra visitor to declare. The provider pre-registers the relay path itself; the hole-punch
work-conn is marked `protocol="nathole"`, while the relay conn carries the same 1-byte tag, inside the
encryption that frps ends on each side.

**UDP moves back to the tunnel** (1.10.87 and later). The hole often opens only after the first packets have
gone through frps. From then on new UDP flows take the tunnel, and those already on the relay follow once they
have been quiet for 30 seconds. They are not moved while in use: the local service would see them come from
another port, which a game server takes for another player. If the tunnel dies while the relay is still open,
UDP goes back to it at once. A TCP connection stays on the path it started on.

```toml
# Provider side (machine with RDP)
[[proxies]]
name = "pc-rdp"
type = "xtcp+xudp"
secretKey = "KEY_RDP"
localIP = "127.0.0.1"
localPort = 3389        # used for BOTH TCP and UDP
# localPortUDP = 3389   # (optional) change if UDP listens on a different port; default = localPort

# Accessor side
[[visitors]]
name = "pc-rdp-visitor"
type = "xtcp+xudp"
serverName = "pc-rdp"
secretKey = "KEY_RDP"
bindAddr = "127.0.0.1"
bindPort = 13389        # open mstsc → 127.0.0.1:13389 to reach the Desktop
keepTunnelOpen = true
# fallbackTimeoutMs = 1000   # (optional) how long to wait for P2P before falling back to relay
```

### `tcp+udp` — combine TCP + UDP on **a single public port**

One relay proxy opens **both TCP and UDP** on **the same `remotePort`** at frps. Mechanism:
the TCP work-conn carries an empty protocol (default), while the UDP work-conn is flagged
`"udp"` so frpc routes it to the correct handler. No visitor needed (connect straight to the public port).

```toml
[[proxies]]
name = "voice"
type = "tcp+udp"
localIP = "127.0.0.1"
localPort = 8000
localPortUDP = 8001    # (optional) different local UDP port; default = localPort
remotePort = 9000     # public TCP+UDP port on frps
```

### `stcp+sudp` — combine TCP + UDP **secretly** over relay

The secret version of `tcp+udp`: it opens no public port and is reached through a **visitor** that
holds the same `secretKey`. On frps it looks exactly like stcp/sudp (a single secret listener); the TCP/UDP
splitting lives entirely on the client via a 1-byte tag per stream (inside the encryption, which frps ends on each side).

> With `transport.useEncryption` or `transport.useCompression`, `stcp+sudp` needs **1.10.86 or later on both
> frpc**; before that the relay did not work with either option. The same goes for `xtcp+xudp` when it falls
> back to frps.

```toml
# Provider side
[[proxies]]
name = "priv"
type = "stcp+sudp"
secretKey = "KEY_PRIV"
localIP = "127.0.0.1"
localPort = 22
# localPortUDP = 22   # (optional) default = localPort

# Accessor side
[[visitors]]
name = "priv-visitor"
type = "stcp+sudp"
serverName = "priv"     # matches the proxy name directly
secretKey = "KEY_PRIV"
bindAddr = "127.0.0.1"
bindPort = 6100         # opens BOTH TCP and UDP at 127.0.0.1:6100
```

### `mc` — Minecraft host-based routing (Cloudflare-Spectrum style)

Route **many Minecraft (Java Edition) servers through one public port**, choosing the backend by the
**hostname in the client handshake** (the address the player typed) — exactly the way HTTPS proxies route
by TLS SNI. Inspired by [mc-gateway](https://github.com/tursom/mc-gateway); requested in issue
[#5390](https://github.com/fatedier/frp/issues/5390).

**No frps configuration at all** — the public port is declared on frpc via `remotePort`. frps opens it
lazily on first use and shares one listener among every `mc` proxy on the same port (even across
different frpc clients), releasing it when the last one disconnects. `allowPorts` still applies.

```toml
# frps.toml — NOTHING is needed for Minecraft.

# frpc.toml — each server is one proxy; reuse the same remotePort to multiplex by host.
[[proxies]]
name = "survival"
type = "mc"
localIP = "127.0.0.1"
localPort = 25565
remotePort = 25565                        # public port on frps (declared here, not on frps)
customDomains = ["survival.example.com"]  # the address players connect with

[[proxies]]
name = "creative"
type = "mc"
localPort = 25566
remotePort = 25565                        # same port -> shared listener, routed by host
customDomains = ["creative.example.com"]
```

Point each domain's DNS at the frps IP; the player just types `survival.example.com` and frps forwards
the connection — handshake intact — to the matching backend. No visitor needed; `subdomain` also works
when `subDomainHost` is set on frps.

### `pe` — Minecraft: Bedrock Edition host-routing (UDP/RakNet)

The Bedrock counterpart of `mc`. Bedrock speaks **UDP/RakNet** and only carries the hostname the player
typed **inside the login packet** (after the RakNet handshake), so — unlike Java `mc` — frps cannot peek
it. Instead **frpc runs a full Bedrock router** ([gophertunnel](https://github.com/sandertv/gophertunnel)):
it terminates each connection, reads the login `ServerAddress`, and re-originates to the matching local
server. frps only opens the public UDP port and tunnels datagrams (it treats `pe` exactly like `udp` — **no
gophertunnel on frps**). Modeled on [WaterdogPE](https://github.com/WaterdogPE/WaterdogPE) `forced_hosts`.

```toml
# frps.toml — NOTHING is needed for Bedrock.

# frpc.toml — one public UDP port, many Bedrock servers routed by hostname.
[[proxies]]
name = "bedrock"
type = "pe"
remotePort = 19132                          # public UDP port on frps
[proxies.forcedHosts]                        # hostname the player types -> local Bedrock server
"survival.example.com" = "127.0.0.1:19133"
"creative.example.com" = "127.0.0.1:19134"
```

> **Backends must run in offline mode** (`online-mode=false`): the router dials them without an Xbox
> token, WaterdogPE-style. Bedrock protocol support tracks the bundled gophertunnel version. Only `frpc`
> carries the Bedrock stack — `frps` stays clean.

---

## 2. Default `wireProtocol = v2`

The `transport.wireProtocol` default is switched from **v1 → v2** because v1 has weak security. v2 uses
a new codec with AEAD encryption. The original v1 is **kept intact** and can still be re-enabled, which is
needed to reach an frps older than v0.69.0:

```toml
[transport]
wireProtocol = "v1"   # only for an frps that does not know v2
```

Declare nothing → v2 runs. frps auto-detects v1/v2 via a magic number, so the two sides don't need
to be matched manually.

---

## 3. Fix for reconnect getting stuck on v2 (issue #5355)

Original symptom: *"出现 i/o deadline reached 后大概率不能重连"* — after hitting
`i/o deadline reached`, frpc logs in again with the old `runID` but keeps failing forever, forcing you to
restart frpc. This fork **resets the `runID` after 3 failed logins** so that the next
attempt is a fresh, clean login session (like a restart), enabling self-recovery.

Only logins that reached frps count (1.10.87 and later). While frps cannot be reached at all, frpc keeps its
`runID`: frps may still be holding the old session, and without the `runID` the proxies would be refused with
"proxy already exists" until frps notices that the old connection is dead.

---

## 4. Dashboard

**frpc** — the admin API and the Vue UI (`web/frpc`) create, edit and display all six new types as real
proxies, and as visitors where they have one. New besides that:

- a **Secure Access** section on every public proxy ([section 7](#7-secure-access--lock-a-proxy-behind-a-key));
- a **Settings** page for everything above the proxies: server address, transport, TLS, auth, the dashboard
  itself and the log. **Restart frpc** after saving it: a reload only applies proxies and visitors. Comments in
  the config file are not kept.

**frps** — the UI (`web/frps`) lists the new types and has a **Firewall** page
([section 8](#8-firewall--rules-and-a-blacklist-provider)). It also shows the traffic and connections of P2P
tunnels. Those never pass through frps, so the frpc on the provider side reports them every 10 seconds.

---

## 5. Build

Building needs Go 1.26 or later, and Node 22.18+ or 24.11+ for the dashboards. With make, `make web build`
does everything. The same steps by hand, here for Windows:

```bash
# 1. The dashboards, which get embedded into the binaries:
cd web
npm install
npm run build --workspace frps
npm run build --workspace frpc
cd ..

# 2. The binaries:
go build -trimpath -ldflags "-s -w" -tags frps -o bin/frps.exe ./cmd/frps
go build -trimpath -ldflags "-s -w" -tags frpc -o bin/frpc.exe ./cmd/frpc
```

- Keep `-tags frps`. Without it frps is built with the client side in it, including the Bedrock stack of `pe`.
- For a quick dev build without the dashboards, skip step 1 and use `-tags frps,noweb` and `-tags frpc,noweb`.
- For Windows Server 2012 R2, build with Go 1.26 (`GOTOOLCHAIN=go1.26.12`): programs built with Go 1.27 do not
  start there.

Binaries are emitted to the `bin/` directory. Verify the sample configs:

```bash
./bin/frpc.exe verify -c examples/frpc_example.toml
./bin/frps.exe verify -c examples/frps_example.toml
```

---

## 6. Configuration examples

`examples/frpc_example.toml` and `examples/frps_example.toml` are configuration sets for both sides,
with English comments on every entry — including all of the new types above. Secure access is in
`conf/frpc_full_example.toml`.

---

## 7. Secure access — lock a proxy behind a key

Any public proxy (`tcp`, `udp`, `http`, `https`, `tcpmux`, `tcp+udp`, `mc`, `pe`) can require visitors
to present a key before frps forwards anything to the backend. The key is `<title>: <key>` — a name
you choose (`auth`, `dangnhap`, …) and the secret itself — and it can be presented in several ways,
each switched on or off on its own:

| Method | How the visitor presents it | Effect |
|---|---|---|
| `link` | opens `http://<frps>:<port>/?dangnhap=KEY` once | unlocks their IP for `unlockSeconds` (http proxies also set a cookie) |
| `basic` | opens `http://<frps>:<port>/`; the browser asks for a username and password: `dangnhap` and `KEY` (scripts: `curl -u dangnhap:KEY`) | unlocks their IP (on http proxies it also admits the request) |
| `header` | any request with the header `dangnhap: KEY` | unlocks their IP (on http proxies it admits that request) |
| `form` | a POST with the form field `dangnhap=KEY` | unlocks their IP |
| `json` | a POST with the JSON body `{"dangnhap": "KEY"}` | unlocks their IP |
| `bearer` | any request with `Authorization: Bearer KEY`, the way API clients send an API key | admits that request (on tcp proxies it goes straight to the backend and unlocks the IP) |
| `line` | sends `dangnhap: KEY` as the first line of the connection | admits that connection; the rest goes to the backend |

`http` stands for `header`, `form` and `json` together. An empty `secure.methods` means `link`, `http`
and `line`; `basic` and `bearer` are only on when listed. `basic` and `bearer` cannot be combined with an
http proxy's own `httpUser`/`httpPassword`, which read the same `Authorization` header.

Games, RDP and SSH cannot send a key themselves, so the usual flow is: open the link once, then
connect as normal. frps serves the link on the proxy's own port — for `udp`/`pe` it listens on TCP
with the same port number, for `mc` it routes the request by its `Host` like a handshake, and for
`https` it is served on frps' `vhostHTTPPort` for the proxy's domain. The sign-in page asks for the
title and the key like a username and password.

A `tcp` or `tcp+udp` proxy whose backend speaks TLS — a web server, or frpc's `https2http` plugin — can
be opened as `https://` too. frps cannot open that TLS, so until the visitor is signed in it answers
with a self-signed certificate of its own (kept in `.autogen_secure_tls.pem` next to frps), shows the
sign-in, then redirects back, and from then on the connection goes straight to the backend. The
browser warns about frps' certificate once.

More than one login: `secure.credentials` adds title/key pairs next to `secure.title`/`secure.key`,
each opening the proxy on its own — one per person, so one can be taken away without changing
everybody else's. A key only works under its own title; a bearer token, which carries no title, may be
any login's key.

```toml
[[proxies]]
name = "minecraft"
type = "tcp"
localPort = 25565
remotePort = 25565
secure.enable = true
secure.title = "dangnhap"
secure.key = "change-me-please"
# secure.credentials = [{ title = "anna", key = "another-key" }]  # more logins
# secure.methods = ["link", "basic", "bearer"]  # empty = link, http and line
# secure.unlockSeconds = 43200               # 12 hours
# secure.allowIPs = ["203.0.113.0/24"]       # only these may connect, and they still need the key
# secure.trustedIPs = ["198.51.100.7"]       # these connect without the key
# secure.antiSpam.maxFailures = 5            # wrong keys before a ban (-1 = off)
# secure.antiSpam.maxAttemptsPerMinute = 30  # tries without a valid key per minute (-1 = off)
# secure.antiSpam.banSeconds = 600
```

The frpc dashboard has a **Secure Access** section with a switch for each method, a key generator and
ready-to-copy examples; the frps dashboard shows the settings but never the key.

- frpc refuses to start a secure proxy on an frps that does not support it — an older frps would
  silently serve it unlocked — or that does not know what it uses: `basic`, `header`, `form`, `json` and
  `bearer` need an frps of 1.10.83 or later, `secure.credentials` one of 1.10.85 or later. frps rejects
  methods the proxy type cannot carry (`line` on `http`, `https` and `mc`).
- The unit of trust is the IP address: everyone behind the same NAT shares an unlock, and the address
  is the one frps sees directly (a CDN in front of frps hides visitors' real IPs).
- Not available with `loadBalancer.group`, nor on `stcp`/`sudp`/`xtcp` and their merged types, which
  already require `secretKey`.

---

## 8. Firewall — rules and a blacklist provider

frps can decide who may connect before anything else happens. It is managed from the **Firewall** page
of the frps dashboard (so `webServer.port` must be set), saved to `frps_firewall.json` in the directory
frps runs from, and every change applies immediately.

A connection is decided in this order:

1. **Rules** — ordered allow/deny by IP, CIDR or domain name and by the frps port the connection arrived
   on; the first match wins. A domain is resolved in the background and looked up again every minute,
   so a rule naming a dynamic-DNS name keeps following its address.
2. **Blacklist provider** (optional) — for an address no rule names, frps asks an FRPControl service
   (URL + API key) or any HTTP API (URL, method, headers, JSON path) whether it is listed, and caches
   the answer (`cacheTTLSec`, default 300). The first connection from a new address does not wait for the
   answer, so a listed address can get one through; **Wait for the first answer** makes proxies wait instead.
   With a default policy of deny the provider is not asked, as those addresses are refused anyway.
3. **Default policy** — allow or deny.

User connections to every proxy are checked. The control port (with the kcp, quic and ssh gateway
ports) and the dashboard (with `metricsServer.port`) are checked only when their switches on the page
are on.

When the provider cannot be reached:

- The control port and the dashboard stay open — they never refuse anyone because the provider is down.
  Builds before 1.10.83 did, and when the provider was published through one of frps' own clients,
  that client could never log back in to bring it back.
- Proxies keep each address's last answer (for up to a day) and treat an address the provider has never
  answered for as **Fail-open** says — off by default, which refuses it.
- The page shows whether the provider is answering, and frps logs when it goes away and comes back.

The firewall decides who may connect, not how often: there is no rate limiting. Floods have to be
stopped in front of frps, by the host firewall or the hosting provider.

---

## 9. Other settings only this fork has

| Setting | In | What it does |
|---|---|---|
| `webServer.allowCIDRs` | frps and frpc | Addresses and CIDRs that may open the dashboard; everybody else is cut off before the login. Empty (default) = everybody |
| `webServer.maxLoginFailures` | frps and frpc | Bans an address after this many wrong passwords. 0 (default) = off |
| `webServer.loginBanSeconds` | frps and frpc | How long such a ban lasts. Default 600 |
| `maxBandwidthPerProxy` | frps | The most any one proxy may move through frps, both directions together. Holds whatever the client sets as its own `transport.bandwidthLimit`. P2P traffic does not pass through frps, so it is not limited. Default: no limit |
| `udpSessionTimeout` | frps | Seconds without a packet after which a UDP user no longer counts as a connection on the dashboard, where it can stay up to half as long again. Default 15 |

```toml
# frps.toml
webServer.allowCIDRs = ["127.0.0.1", "203.0.113.0/24"]
webServer.maxLoginFailures = 3
webServer.loginBanSeconds = 600
maxBandwidthPerProxy = "10MB"     # per second; KB or MB
udpSessionTimeout = 15
```

---

*Any other features, options, and documentation not listed here: see the original repo
[fatedier/frp](https://github.com/fatedier/frp).*
