# Security & Quality Checks

Run these after every coding session before committing or pushing.

## Full Workflow

```bash
export PATH=$HOME/.local/go/bin:$HOME/.local/bin:$HOME/go/bin:$PATH

# 1. Compile check
make build

# 2. Module integrity (tampered deps)
go mod verify

# 3. CVE scan — stdlib + dependencies
govulncheck ./...

# 4. Linters: gosec, modernize, unparam, gci, gofumpt, go vet, ...
golangci-lint run --disable=staticcheck

# 5. Staticcheck: deprecated API (SA1019), logic bugs (SA4023), ...
golangci-lint run --default=none --enable=staticcheck

# 6. Secret scan (false positives suppressed in .gitleaks.toml)
gitleaks detect --source . --no-git --config .gitleaks.toml

# 7. Unit tests
make test

# 8. E2E tests (slow ~10 min, run when touching transport/proxy logic)
# make e2e
```

## Expected clean output

| Step | Expected |
|------|----------|
| go mod verify | `all modules verified` |
| govulncheck | `0 vulnerabilities` in your code |
| golangci-lint | `0 issues.` |
| staticcheck | `0 issues.` |
| gitleaks | `no leaks found` |
| make test | all PASS |
| make e2e | 299/301 pass, 2 skip |

## CI (GitHub Actions) — runs automatically on push/PR

| Workflow | Trigger | Checks |
|----------|---------|--------|
| `golangci-lint.yml` | push master/meobaka/dev, PRs | golangci-lint v2.16.0 (gosec, staticcheck, ...) |
| `security.yml` | push master/meobaka, PRs | go mod verify + govulncheck + gitleaks |
| `codeql.yml` | push master/meobaka, PRs, weekly | CodeQL security-extended |
| `build-and-push-image.yml` | push master | Docker image |
| `goreleaser.yml` | tag push | Release binaries |

> **Tip:** Push lên GitHub rồi xem tab **Actions** — không cần chạy local nữa trừ khi muốn kiểm tra nhanh trước khi push.

## False positives suppressed (.gitleaks.toml)

- `conf/frpc_full_example.toml` — placeholder credentials in example config
- `web/frpc/src/components/proxy-form/ProxySecureSection.vue` — `KEY_ALPHABET` is a base58 charset, not a secret
