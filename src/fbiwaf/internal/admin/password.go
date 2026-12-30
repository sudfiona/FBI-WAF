package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"fbiwaf/internal/bcrypt"
	"fbiwaf/internal/config"
	"fbiwaf/internal/pwcrypto"
)

const (
	// maxBcryptCost bounds the work factor a config may request. bcrypt cost
	// is 2^cost Blowfish rounds, so a hash with cost 31 turns every login into
	// a local CPU bomb.
	maxBcryptCost = 15
	// minPlainLen is the floor for the explicit plaintext escape hatch.
	minPlainLen = 12
	// minSecretLen keeps the link-crypt HMAC key out of "123456" territory.
	minSecretLen = 16
)

// weakPasswords are the shipped defaults, documentation placeholders and the
// classic dictionary entries. Comparison is case-insensitive.
var weakPasswords = map[string]bool{
	"":              true,
	"admin":         true,
	"administrator": true,
	"root":          true,
	"password":      true,
	"passw0rd":      true,
	"123456":        true,
	"12345678":      true,
	"qwerty":        true,
	"changeme":      true,
	"change-me":     true,
	"default":       true,
	"请改我":           true,
	"修改我":           true,
	"fbiwaf":        true,
	"fbiwaf@2026":   true,
}

// placeholderSecrets are the example values that ship in docs and sample
// configs. A secret that appears in public material protects nothing.
var placeholderSecrets = map[string]bool{
	"": true,
	"0b6f3a5c19d84e2fa7c3b5d19e8f7a2c4d6e8f0a1b3c5d7e9f1a3b5c7d9e1f3a": true,
	"secret":                           true,
	"changeme":                         true,
	"change-me":                        true,
	"example":                          true,
	"example-secret":                   true,
	"your-secret-here":                 true,
	"please-change-me":                 true,
	"please-change-this":               true,
	"fbiwaf-secret":                    true,
	"0000000000000000":                 true,
	"0123456789abcdef":                 true,
	"0123456789abcdef0123456789abcdef": true,
}

// IsBcryptHash reports whether s is a bcrypt modular-crypt hash.
func IsBcryptHash(s string) bool {
	if len(s) != 60 {
		return false
	}
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

// bcryptCost returns the work factor encoded in a bcrypt hash.
func bcryptCost(s string) (int, bool) {
	if !IsBcryptHash(s) {
		return 0, false
	}
	cost := 0
	for i := 4; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		cost = cost*10 + int(s[i]-'0')
	}
	return cost, true
}

// IsMilitaryHash reports whether s is a military-grade $fbi-mil$v1$
// (Argon2id + HMAC-SHA512 Pepper + AES-256-GCM AEAD) encrypted password envelope.
func IsMilitaryHash(s string) bool {
	return pwcrypto.IsMilitaryEnvelope(s)
}

// IsSecurePasswordHash reports whether s is either a military-grade encrypted
// envelope ($fbi-mil$v1$) or a legacy bcrypt hash ($2a$/$2b$/$2y$).
func IsSecurePasswordHash(s string) bool {
	return IsMilitaryHash(s) || IsBcryptHash(s)
}

// HashPassword seals plain into a military-grade $fbi-mil$v1$ envelope
// (Argon2id memory-hard KDF + HKDF-separated HMAC-SHA512 Pepper + AES-256-GCM AEAD).
//
// cost in [4..7] selects the fast 16 MiB profile (used by unit tests); all other
// values (including 0 or >=8) enforce the full production 64 MiB (m=65536, t=3, p=4) profile.
func HashPassword(plain string, cost int) (string, error) {
	if len(plain) == 0 {
		return "", errors.New("密码不能为空")
	}
	if len(plain) > pwcrypto.MaxPasswordBytes {
		return "", fmt.Errorf("密码长度超过 %d 字节上限", pwcrypto.MaxPasswordBytes)
	}
	params := pwcrypto.DefaultParams()
	if cost >= bcrypt.MinCost && cost <= 7 {
		params = pwcrypto.TestFastParams()
	}
	return pwcrypto.Seal(plain, params)
}

// VerifyPasswordDetailed checks plaintext against the stored credential and
// reports whether the credential should be upgraded to the latest military-grade
// envelope (e.g. legacy bcrypt hash or rotated Master Key).
func VerifyPasswordDetailed(stored, plain string) (matched bool, needsUpgrade bool) {
	h := strings.TrimSpace(stored)
	if pwcrypto.IsMilitaryEnvelope(h) {
		return pwcrypto.Verify(h, plain)
	}
	if IsBcryptHash(h) {
		// $2y$ is the PHP-era tag for the same algorithm as $2b$.
		if strings.HasPrefix(h, "$2y$") {
			h = "$2b$" + h[4:]
		}
		return bcrypt.CompareHashAndPassword([]byte(h), []byte(plain)) == nil, true
	}
	if h == "" {
		pwcrypto.DummyVerify(plain)
		return false, false
	}
	return ConstantTimeEqual(h, plain), true
}

// VerifyPassword checks plaintext against the stored credential.
//
// Supports military-grade $fbi-mil$v1$ envelopes (Argon2id + Pepper + AES-256-GCM),
// legacy bcrypt hashes ($2a$/$2b$/$2y$), or — only when admin.allow_plain is
// explicitly enabled — a literal password.
func VerifyPassword(stored, plain string) bool {
	ok, _ := VerifyPasswordDetailed(stored, plain)
	return ok
}

// ConstantTimeEqual compares two strings without leaking their length or
// content through timing: both sides are first reduced to a fixed 32 bytes.
func ConstantTimeEqual(a, b string) bool {
	x := sha256.Sum256([]byte(a))
	y := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

// CheckCredentials is the startup gate for the management plane. It returns a
// human readable reason instead of a bare bool so the operator knows exactly
// which field to fix.
func CheckCredentials(a config.Admin) error {
	user := strings.TrimSpace(a.User)
	if user == "" {
		return errors.New("admin.user 为空")
	}
	if strings.ContainsAny(user, ":\r\n\x00") {
		return errors.New("admin.user 含非法字符（冒号/换行/NUL）")
	}

	pass := strings.TrimSpace(a.Password)
	switch {
	case IsMilitaryHash(pass):
		if err := pwcrypto.ValidateEnvelope(pass); err != nil {
			return fmt.Errorf("admin.password 军工级加密凭据非法：%v", err)
		}
	case IsBcryptHash(pass):
		cost, ok := bcryptCost(pass)
		if !ok {
			return errors.New("admin.password 的 bcrypt 格式非法（salt/cost 段无法解析）")
		}
		if cost < bcrypt.MinCost || cost > maxBcryptCost {
			return fmt.Errorf("admin.password 的 bcrypt cost=%d 超出允许范围 %d-%d", cost, bcrypt.MinCost, maxBcryptCost)
		}
	case pass == "":
		return errors.New("admin.password 为空：请写入军工级加密凭据（fbiwaf -hashpass '<密码>'）")
	case weakPasswords[strings.ToLower(pass)]:
		return fmt.Errorf("admin.password 是默认/占位口令 %q，拒绝启动", pass)
	case !a.AllowPlain:
		return errors.New("admin.password 是明文：请改为军工级加密凭据（$fbi-mil$v1$，用 -hashpass 生成），仅调试时可在 admin.allow_plain: true 下使用明文")
	case len([]rune(pass)) < minPlainLen:
		return fmt.Errorf("admin.password 明文长度不足 %d 字符", minPlainLen)
	}

	secret := strings.TrimSpace(a.Secret)
	switch {
	case secret == "":
		return errors.New("admin.secret 为空：请写入随机密钥（fbiwaf -gensecret 生成）")
	case placeholderSecrets[strings.ToLower(secret)]:
		return errors.New("admin.secret 是示例/占位值，拒绝启动（用 -gensecret 生成新值）")
	case len(secret) < minSecretLen:
		return fmt.Errorf("admin.secret 长度不足 %d 字符（当前 %d）", minSecretLen, len(secret))
	}
	return nil
}

// RedactedPassword is what GET /api/config returns instead of a real credential.
const RedactedPassword = "**redacted**"
