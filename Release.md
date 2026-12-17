This release merges upstream frp v0.72.1 and fixes several ways a tunnel could stay down after a short network cut or a flood of connections. It covers everything since 1.10.85; 1.10.86 was never published.

## Features

* **`metricsServer` on frps and frpc.** A port of its own for health checks, metrics and optional profiling, without exposing the dashboard or the admin API. It is off until `metricsServer.port` is set, listens on `127.0.0.1` by default, and has its own login and TLS. On frps, the firewall's dashboard switch covers it too.
* **frpc can check the server's certificate against the system's CAs** with `transport.tls.useSystemCa`, alone or together with `trustedCaFile`.
* **`frpc reload` picks up renewed certificates** of `https2http` and `https2https` plugins without cutting open connections. If the new files cannot be read, the old certificate stays and the proxy's status shows the error.
* **Smaller UDP packets on the wire.** `udp`, `sudp`, `pe` and `tcp+udp` use a binary format when both sides support it under wire protocol v2, and the old one otherwise.

## Improvements

* **UDP of `xtcp+xudp` moves to the P2P tunnel.** When the first packets arrived before the hole was open, all UDP stayed on the frps relay for as long as anything was sent. New flows now take the tunnel as soon as it opens, and flows already on the relay follow once they have been quiet for 30 seconds. They are not moved while in use, because the local service would see them come from another port, and a game server takes that for another player. If the tunnel dies while the relay is still open, UDP goes back to it at once.
* frps no longer asks for more work connections than it needs. A burst of 200 users used to open about 130 connections that were thrown away.
* frps closes a connection that opens more than two streams before logging in, or that has not logged in after 30 seconds.
* HTTP requests that match no route get a 404 instead of going through the reverse proxy.

## Fixes

### Connections that stayed down

* **A network cut of 8 to 30 seconds kept proxies down for another 30 to 40 seconds** with "proxy already exists". frpc gave up its session after three failed attempts even when it had not reached frps at all. It now keeps the session and takes it over when the network is back.
* **Ports stopped answering until a restart** after the system ran out of file descriptors or socket buffers for a moment, as in a flood of connections. This hit HTTPS and tcpmux ports, TCP proxy groups, the ssh gateway and visitors, and with some errors the main port as well. They now keep trying.
* **frpc could hang forever** on a server, proxy or port forward that accepts the connection and then says nothing, with `websocket`, `wss`, `transport.proxyURL` or `tcpMux = false`. It now gives up after 10 seconds, or `dialServerTimeout` if that is longer, and tries again.
* Control connections no longer get stuck after a failed write, which could block reconnecting, and proxy changes made while frpc was reconnecting are no longer lost.
* yamux no longer uses a full CPU core after a session shuts down.

### P2P and visitors

* **`stcp+sudp` and `xtcp+xudp` never worked through frps with `useEncryption` or `useCompression`.** They do now. Both frpc need this version.
* With a NAT that needs 256 open ports, a packet that arrived early was dropped and the hole with it.
* P2P tunnels only accept the address the hole was punched to, and `allowUsers` can no longer be skipped by a modified visitor that holds the secret key.

### Security

* **A client could crash frps** by logging in with a negative `pool_count`.
* **A tcpmux proxy with `httpPassword` but no `httpUser` asked for no password at all.**
* `customDomains` under `subDomainHost` could be registered by changing upper and lower case.
* Go and the dependencies were updated. govulncheck finds no known vulnerability in code frp uses.

### Other

* Connections to the backend stayed open after the user left when the bandwidth limit was on the server side, including `maxBandwidthPerProxy`.
* Two proxies could be given the same reserved port, and a `tcp+udp` proxy that failed to start could keep its port until frps restarted.
* Health checks count failures in a row, so one success resets `healthCheck.maxFailed`.
* HTTP CONNECT tunnels no longer lose data sent right after the request.
* Daily traffic is counted correctly across daylight-saving changes.

## Compatibility

* Update both frps and frpc. Older versions still work with this one; only `stcp+sudp`, and `xtcp+xudp` when it goes through frps, need this version on both frpc if encryption or compression is on.
* `/healthz`, `/metrics` and pprof on `webServer`, and `enablePrometheus`, still work but are deprecated upstream in favor of `metricsServer`. Upstream may remove them in v0.80.0.
* Existing `frps_firewall.json` files and secure access settings load unchanged.
* Building from source needs Go 1.26. The Windows binaries are built with it too, so that they run on Windows Server 2012 R2.
