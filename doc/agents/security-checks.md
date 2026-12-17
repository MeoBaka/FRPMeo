# Security & Quality Checks

Run these after every coding session before committing or pushing.

## CI Stage Flow

```
Stage 1 · Secrets & Syntax    ~10-30 s   gitleaks, go vet                       ← STOP on fail
Stage 2 · Static Analysis     ~1-3 min   golangci-lint, govulncheck, semgrep     ← STOP on fail
Stage 3 · Build + Test        ~10-15 m   make build, make test, make e2e, CodeQL ← STOP on fail (e2e: warning)
Stage 4 · Binary CVE          ~30 s      trivy fs bin/frps bin/frpc              ← STOP on fail
─────────────────────────────────────────────────────────────────────────────────────────────────
Stage 5 · Runtime HTTP        ~5-7 min   Nuclei, Wapiti, ZAP  (LOCAL ONLY)
```

## Full Local Workflow

```bash
export PATH=$HOME/.local/go/bin:$HOME/.local/bin:$HOME/go/bin:$PATH

# ── Stage 1: Secrets & syntax ──────────────────────────────────────────
# Secret scan (false positives suppressed in .gitleaks.toml)
gitleaks detect --source . --no-git --config .gitleaks.toml

# Go syntax / type errors (fast fail)
go vet ./...

# ── Stage 2: Static analysis ───────────────────────────────────────────
# Module integrity (tampered deps)
go mod verify

# CVE scan — stdlib + dependencies
govulncheck ./...

# Linters: gosec, modernize, unparam, gci, gofumpt, go vet, ...
golangci-lint run --disable=staticcheck

# Staticcheck: deprecated API (SA1019), logic bugs (SA4023), ...
golangci-lint run --default=none --enable=staticcheck

# SAST cross-language rules
semgrep scan --config=auto --lang=go ./...

# ── Stage 3: Build + Tests ─────────────────────────────────────────────
make build
make test

# E2E tests (slow ~10 min, run when touching transport/proxy logic)
# make e2e

# ── Stage 4: Binary CVE scan (after build) ─────────────────────────────
trivy fs bin/frps bin/frpc

# ── Stage 5: Runtime HTTP scans (local only, needs frps running) ────────
# Start 3 isolated frps instances:
#   frps -c test-frps.toml --webServer.port 47201 &  # for Nuclei
#   frps -c test-frps.toml --webServer.port 47202 &  # for Wapiti
#   frps -c test-frps.toml --webServer.port 47203 &  # for ZAP

# Nuclei — comprehensive template-based scanner
# nuclei -u http://admin:admin@127.0.0.1:47201 -severity low,medium,high,critical \
#   -o /tmp/nuclei-report/frps-nuclei.json -je /tmp/nuclei-report/frps-nuclei.html

# Wapiti — passive + active web scanner
# python3 -m wapiti -u http://127.0.0.1:47202 --auth-cred "admin%admin" \
#   --auth-method basic -f html -o /tmp/wapiti-report/ --flush-session

# ZAP — active scanner with auth (run as daemon)
# zaproxy -daemon -port 8090 -config api.key=zap-key &
# (configure auth + spider + active scan via ZAP API)
```

## Expected clean output

| Step | Expected |
|------|----------|
| gitleaks | `no leaks found` |
| go vet | (no output) |
| go mod verify | `all modules verified` |
| govulncheck | `0 vulnerabilities` in your code |
| golangci-lint | `0 issues.` |
| staticcheck | `0 issues.` |
| semgrep | `0 findings` |
| make test | all PASS |
| make e2e | 299/301 pass, 2 skip |
| trivy | `0 vulnerabilities` |
| Nuclei | 0 findings (medium+) |
| Wapiti | 0 anomalies |
| ZAP | 0 Medium+ alerts |

## CI (GitHub Actions) — runs automatically on push/PR

| Workflow | Trigger | Checks |
|----------|---------|--------|
| `golangci-lint.yml` | push master/meobaka/dev, PRs | golangci-lint v2.16.0 (gosec, staticcheck, ...) |
| `security.yml` | push master/meobaka, PRs | Stage 1–4: go vet, gitleaks, govulncheck, semgrep, build, test, e2e, trivy |
| `codeql.yml` | push master/meobaka, PRs, weekly | CodeQL security-extended |
| `build-and-push-image.yml` | push master | Docker image |
| `goreleaser.yml` | tag push | Release binaries |

> **Stage 5 runtime scans** (Nuclei/Wapiti/ZAP) run local only — require a live frps process, too slow for PR CI.

> **Tip:** Push lên GitHub rồi xem tab **Actions** — không cần chạy local nữa trừ khi muốn kiểm tra nhanh trước khi push.

## Tool install notes

```bash
# trivy (binary CVE scanner)
wget -qO- https://github.com/aquasecurity/trivy/releases/latest/download/trivy_Linux_64bit.tar.gz \
  | tar xz -C ~/.local/bin trivy

# nuclei
# Download binary: https://github.com/projectdiscovery/nuclei/releases

# wapiti
python3 -m pip install wapiti3

# zaproxy
sudo snap install zaproxy --classic
```

## False positives suppressed (.gitleaks.toml)

- `conf/frpc_full_example.toml` — placeholder credentials in example config
- `web/frpc/src/components/proxy-form/ProxySecureSection.vue` — `KEY_ALPHABET` is a base58 charset, not a secret
