# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `v2.3.x` | ✅ |
| `v2.2.x` | ✅ (Security fixes only) |
| `< v2.2.0` | ❌ (Please upgrade via `sudo fbiwaf-update`) |

## Security Architecture Highlights

FBI-WAF is designed with defense-in-depth across both the data plane and control plane:

1. **Military-Grade Password Vault (`internal/pwcrypto`)**:
   - Pure-Go RFC 7693 BLAKE2b + RFC 9106 Argon2id (`64 MiB`, `t=3`, `p=4`, 256-bit salt, up to 1024-byte passwords).
   - Key-split isolation via `FBIWAF_MASTER_KEY` or `systemd LoadCredential=` (`root:root 0400` + `InaccessiblePaths`).
   - HKDF-SHA256 derived independent Pepper (`HMAC-SHA512`) and AEAD (`AES-256-GCM`) envelope (`$fbi-mil$v1$`).
2. **Strict Control-Plane Hardening**:
   - Strict Content-Security-Policy (`script-src 'self'; style-src 'self'`), zero `innerHTML`/`eval` sinks, HttpOnly/SameSite session cookies, and redacted secret handling across all `/api/config` and `/api/v1/*` endpoints.
   - Constant-time HMAC verification for PoW challenge clearances, LinkCrypt redirects, origin cloaking, and bigscreen share tokens.
3. **Anti-Poisoning Supply Chain Protection**:
   - Release installers enforce SHA-256 integrity checks by default.
   - Online corpus sync enforces HTTPS allowlists, DNS rebinding / SSRF IP filtering, dual-CDN cross-verification, and zero-false-positive benign corpus regression gates.

## Reporting a Vulnerability

If you discover a security vulnerability in FBI-WAF, please **do not** open a public issue with exploit details.

1. Use **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability`) on `sudfiona/FBI-WAF`.
2. Include reproduction steps, affected version, impact assessment, and (optionally) a suggested patch.
3. We aim to acknowledge reports within 48 hours and release verified fixes with CVE/advisory attribution promptly.
