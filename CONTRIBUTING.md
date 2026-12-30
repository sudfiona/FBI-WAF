# Contributing to FBI-WAF

Thank you for considering contributing to **FBI-WAF**!

## Development Prerequisites

- **Go**: `1.26+` (toolchain `1.27.x` supported)
- **Node.js**: `18+` (for console & website JS syntax verification)
- **Git** and **Docker** (optional, for container builds)

## Local Build & Verification

```bash
cd src/fbiwaf

# 1. Static analysis
go vet ./...

# 2. Race detector on security-critical packages
go test -race ./internal/apishield/... ./internal/bot/... ./internal/cc/... ./internal/pwcrypto/... ./internal/site/...

# 3. Full test suite (all 45 packages)
go test ./...

# 4. Hot-path parallel benchmarks
go test -run=^$ -bench="BenchmarkPickSiteLockFreeParallel|BenchmarkCompiledACLParallel|BenchmarkTxNewIDParallel" -benchmem ./internal/site/...

# 5. Build binary
go build -trimpath -o fbiwaf ./cmd/fbiwaf
```

## Coding & Security Standards

- **Zero unsafe frontend sinks**: Console JS (`internal/admin/console/*.js`) must never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`. Strict CSP (`script-src 'self'; style-src 'self'`) is enforced.
- **Zero data races**: All concurrent state must pass `go test -race`.
- **Backward-compatible configs**: `config.Decode` enables `DisallowUnknownFields`; new fields must carry explicit JSON tags with `omitempty` and safe zero-value defaults.
- **Secret redaction**: Any new credential/key field added to `config.Config` or `config.Site` must be redacted in `redactConfig` and preserved in `restoreConfigSecrets`.
- **Pure LF for shell scripts**: All `*.sh` files must use Unix LF line endings and pass `bash -n`.

## Pull Request Checklist

1. Branch from `main` with a descriptive name (`feat/...`, `fix/...`, `perf/...`).
2. Add unit/integration tests covering both positive and negative security paths.
3. Confirm `go vet ./...`, `go test ./...`, `-race`, and JS syntax checks all pass with zero warnings.
4. Keep commits focused and clearly described.
