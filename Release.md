Covers everything since 1.10.87 (the previous public release). Includes upstream frp v0.72.1 (already in 1.10.87) plus security hardening, upstream bug fixes, and CI improvements.

## Features

* **KCP configurable window size** (`transport.kcpWindow`) — tune KCP throughput for high-latency links.

## Security

* **P2P session authentication** — QUIC (xtcp/xudp) peers now verify the shared key before relaying; unauthenticated peers are rejected.
* **KCP P2P encryption** — xtcp/xudp over KCP sessions are now encrypted with AES-256-GCM BlockCrypt.
* **OWASP security headers** — frps and frpc web dashboards send CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, and X-Permitted-Cross-Domain-Policies on every response (HSTS when TLS is enabled).
* **MPTCP disabled** — frps and frpc opt out of kernel MPTCP upgrades (`//go:debug multipathtcp=0`) to avoid unexpected multi-path behavior on Linux kernels that enable it by default.
* **CVE fixes** — toolchain upgraded to Go 1.27.5 to resolve stdlib CVEs; govulncheck finds no known vulnerability.

## Fixes

* **QUIC connector** binds a single-stack UDP socket to prevent multi-socket conflicts on dual-stack hosts (#5670).
* frpc dashboard wireProtocol selector now correctly shows "v2 (default)".
* frpc dashboard Settings save message now says "Restart frpc" instead of "Reload the client".
* Example configs corrected: `transport.poolCount` default is 1 (not 0); heartbeat comment defaults accurate; KCP multi-IP limitation documented.

## Improvements

* 4-stage GitHub Actions security pipeline: gitleaks → govulncheck → build + e2e tests → trivy binary CVE scan.

## Compatibility

* Update both frps and frpc together.
* Existing `frps_firewall.json` files and secure access settings load unchanged.
* Building from source requires Go 1.26. The Windows binaries are built with Go 1.26.12 for compatibility with Windows Server 2012 R2.
