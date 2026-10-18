## Features

* **Secure access per proxy.** Any public proxy (`tcp`, `udp`, `http`, `https`, `tcpmux`, `tcp+udp`, `mc`, `pe`) can be locked behind `<title>: <key>` logins that frps checks before anything reaches the backend. Each way of presenting a key is switched on its own: a link (`?title=key`), the browser's sign-in prompt (the title as the username, the key as the password), a request header, a POST form or JSON field, a bearer token, or the first line of a raw connection. Proxies also get allow and trusted IP lists and bans for repeated wrong keys. It is configured from the frpc dashboard's Secure Access section; the frps dashboard shows the settings but never a key.
* **More than one login per proxy.** `secure.credentials` adds title/key pairs next to `secure.title` and `secure.key`, so each person can have their own and one can be taken away without changing everybody else's. A key only opens the proxy under its own title.
* **Signing in over `https://` on tcp proxies.** When the backend speaks TLS, as with frpc's `https2http` plugin, frps used to reset a visitor it could not read. It now answers with a self-signed certificate of its own, kept in `.autogen_secure_tls.pem` next to frps, shows the sign-in, and then sends the visitor on to the backend. Browsers warn about that certificate once.
* **Bearer tokens for API clients.** On a tcp proxy, a request carrying the bearer token goes straight through to the backend with the token taken out, so API clients such as Ollama or OpenAI-compatible tools work with an API key.
* **Firewall rules can name a domain**, looked up again every `domainRefreshSec` (60 seconds by default), for addresses on dynamic DNS. What each name resolves to is shown under its rule and at `GET /api/firewall/domains`.
* **Reputation provider status** at `GET /api/firewall/provider` and on the Firewall page: whether the provider is answering, since when, and how many addresses it has answered for.
* **`maxBandwidthPerProxy`** in frps.toml caps every proxy's speed whatever the client asks for. A client asking for less still gets what it asked for.
* **Allow list and login bans for management ports.** `webServer.allowCIDRs`, `maxLoginFailures` and `loginBanSeconds` protect the frps dashboard and the frpc admin interface.
* **Client settings as fields in the frpc dashboard.** A Settings page covers the common client config; the raw editor stays as Config (raw).
* The HTTP/1.1 `Upgrade: h2c` handshake keeps working on http proxies, next to prior-knowledge HTTP/2.

## Improvements

* The reputation provider is asked in the background by default. Every address keeps the provider's last answer, which is refreshed after `cacheTTLSec` while the old one stands and kept through an outage for up to a day. `blocking` makes proxies wait for an address's first answer. At most 64 lookups run at once and the cache is bounded.
* The control port's firewall check runs before the protocol multiplexer reads anything, so a refused peer is reset at once instead of being held for up to ten seconds first.
* Firewall refusals are logged one by one while they are few and summarised every five seconds when they pile up. The provider going away and coming back gets one line each.
* A remote desktop session over `tcp+udp`, `stcp+sudp` or `xtcp+xudp` counts as one connection, not two or three.
* frps only writes log colors where something will interpret them, not into files, pipes or plain Windows consoles.
* Upstream fixes are included: control-session replacement leaks on reconnect, an ssh gateway panic on malformed exec requests, the STUN client moved to golib, go-oidc 3.18.0 and quic-go 0.60.0.

## Fixes

* **The firewall could lock out the client that publishes its own reputation provider.** With the provider reached through one of frps' clients, such as FRPControl behind frpc, "provider unavailable" counted as a refusal on the control port, so after any disconnect that client could never log back in to bring the provider back. The control port and the dashboard now never refuse anyone because the provider cannot be reached. Proxies follow `failOpen` only for addresses the provider has never answered for.
* A default policy that was neither `allow` nor `deny` read as allow when set from the dashboard and as deny when loaded from `frps_firewall.json`. It is deny in both places now, and the dashboard rejects it.

## Compatibility

* Existing `frps_firewall.json` files load unchanged.
* The secure methods beyond link, http and line, and more than one login, need frps 1.10.85. frpc says so instead of starting such a proxy on an older frps.
* The Windows binaries are built with Go 1.26, so they still run on Windows Server 2012 R2.
