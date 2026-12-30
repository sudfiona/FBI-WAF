// Package pwcrypto implements a military-grade, defense-in-depth password
// storage vault for FBI-WAF Pro administrative and sub-account credentials:
//
//  1. Pre-KDF Domain-Separated HMAC-SHA512 Pepper (key split outside config.json)
//  2. RFC 9106 Argon2id Memory-Hard KDF (default 64 MiB, t=3, p=4, 256-bit salt)
//  3. AES-256-GCM AEAD Envelope Encryption of the derived digest with strict
//     parameter-bound AAD (confidentiality + tamper-proof anti-downgrade)
//  4. HKDF-SHA256 Key Separation (independent Pepper key and AEAD key from one
//     256-bit Master Key) + Multi-Key Rotation Ring (kid)
//  5. Constant-time comparison, anti-timing-oracle dummy verification, and
//     explicit zeroization of all sensitive memory buffers.
//
// Envelope format:
//
//	$fbi-mil$v1$kid=<8-hex>$m=<memKiB>,t=<time>,p=<threads>$<b64url_salt>$<b64url_nonce>$<b64url_ct_tag>
package pwcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	EnvelopePrefix = "$fbi-mil$v1$"

	// Production military-grade Argon2id defaults (OWASP ASVS L3 / NIST 800-63B).
	DefaultMemoryKiB uint32 = 65536 // 64 MiB memory-hard
	DefaultTimeCost  uint32 = 3     // 3 passes
	DefaultThreads   uint8  = 4     // 4 parallel lanes

	// Safety & anti-DoS parameter bounds.
	MinMemoryKiB uint32 = 16384  // 16 MiB absolute floor (always memory-hard)
	MaxMemoryKiB uint32 = 262144 // 256 MiB anti-OOM ceiling
	MinTimeCost  uint32 = 2
	MaxTimeCost  uint32 = 16
	MinThreads   uint8  = 1
	MaxThreads   uint8  = 8

	MaxPasswordBytes = 1024 // Supports long passphrases (no 72-byte bcrypt limit)

	saltLen      = 32 // 256-bit random salt
	nonceLen     = 12 // 96-bit AES-GCM nonce
	digestLen    = 32 // 256-bit Argon2id tag
	gcmTagLen    = 16 // 128-bit GCM authentication tag
	masterKeyLen = 32 // 256-bit master key
)

// Params controls Argon2id KDF cost parameters.
type Params struct {
	MemoryKiB uint32
	TimeCost  uint32
	Threads   uint8
}

// DefaultParams returns the production military-grade Argon2id profile.
func DefaultParams() Params {
	return Params{
		MemoryKiB: DefaultMemoryKiB,
		TimeCost:  DefaultTimeCost,
		Threads:   DefaultThreads,
	}
}

// TestFastParams returns the minimum-floor Argon2id profile for unit tests
// (still full 16 MiB memory-hard + HMAC-SHA512 Pepper + AES-256-GCM AEAD).
func TestFastParams() Params {
	return Params{
		MemoryKiB: MinMemoryKiB,
		TimeCost:  MinTimeCost,
		Threads:   2,
	}
}

type keyMaterial struct {
	kid       string
	pepperKey [32]byte
	aeadKey   [32]byte
}

// VaultStatus reports non-sensitive vault posture for console UI & audits.
type VaultStatus struct {
	Suite            string `json:"suite"`
	EnvelopeVersion  string `json:"envelope_version"`
	KDF              string `json:"kdf"`
	MemoryKiB        uint32 `json:"memory_kib"`
	TimeCost         uint32 `json:"time_cost"`
	Threads          uint8  `json:"threads"`
	PepperAlgorithm  string `json:"pepper_algorithm"`
	EnvelopeCipher   string `json:"envelope_cipher"`
	ActiveKeyID      string `json:"active_key_id"`
	KeySource        string `json:"key_source"`
	KeyIsolated      bool   `json:"key_isolated"`
	RotatedKeyCount  int    `json:"rotated_key_count"`
	MemoryZeroized   bool   `json:"memory_zeroized"`
	MaxPasswordBytes int    `json:"max_password_bytes"`
}

type proofCacheEntry struct {
	expiresAt    time.Time
	needsUpgrade bool
}

type vaultState struct {
	mu          sync.RWMutex
	initialized bool
	source      string
	keyFilePath string
	active      keyMaterial
	ring        map[string]keyMaterial
	cacheKey    [32]byte
	cacheMu     sync.Mutex
	proofCache  map[[32]byte]proofCacheEntry
}

var (
	globalVault = &vaultState{
		ring:       make(map[string]keyMaterial),
		proofCache: make(map[[32]byte]proofCacheEntry),
	}
	// Anti-OOM semaphore: caps simultaneous 64 MiB Argon2id evaluations to 4 (~256 MiB peak).
	argon2Sem = make(chan struct{}, 4)
)

// Init loads or provisions the isolated 256-bit Master Key.
//
// Resolution order (highest security first):
//  1. FBIWAF_MASTER_KEY env var (64-char hex or base64 32 bytes; never touches disk)
//  2. FBIWAF_MASTER_KEY_FILE env var (explicit 0600 keyfile path, e.g. systemd LoadCredential)
//  3. <dataDir>/vault/master.key (auto-generated 0600 isolated file separate from config.json)
//
// Optional rotation keys are also loaded from FBIWAF_MASTER_KEY_PREV (comma-separated)
// and <dataDir>/vault/master.key.prev so existing encrypted envelopes stay verifiable.
func Init(dataDir string) error {
	return initVault(dataDir, true)
}

// InitReadOnly loads an existing Master Key without creating any files on disk.
// Used by read-only config preflight (-check) running as root so it never leaves
// behind root-owned keyfiles that an unprivileged service user cannot open.
func InitReadOnly(dataDir string) error {
	return initVault(dataDir, false)
}

func initVault(dataDir string, allowCreate bool) error {
	globalVault.mu.Lock()
	defer globalVault.mu.Unlock()

	var raw []byte
	var source string
	var keyPath string
	var err error

	if envKey := strings.TrimSpace(os.Getenv("FBIWAF_MASTER_KEY")); envKey != "" {
		raw, err = decodeMasterKey(envKey)
		if err != nil {
			return fmt.Errorf("pwcrypto: invalid FBIWAF_MASTER_KEY: %w", err)
		}
		source = "env_kms_memory_only"
	} else if envFile := strings.TrimSpace(os.Getenv("FBIWAF_MASTER_KEY_FILE")); envFile != "" {
		raw, err = loadOrCreateKeyFile(envFile, false)
		if err != nil {
			return fmt.Errorf("pwcrypto: load FBIWAF_MASTER_KEY_FILE: %w", err)
		}
		credDir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY"))
		if (credDir != "" && strings.HasPrefix(envFile, credDir)) || strings.HasPrefix(envFile, "/run/credentials/") {
			source = "systemd_load_credential_ram"
		} else {
			source = "isolated_keyfile_env"
		}
		keyPath = envFile
	} else if strings.TrimSpace(dataDir) != "" {
		keyPath = filepath.Join(strings.TrimSpace(dataDir), "vault", "master.key")
		raw, err = loadOrCreateKeyFile(keyPath, allowCreate)
		if err != nil {
			if !allowCreate && errors.Is(err, os.ErrNotExist) {
				raw = make([]byte, masterKeyLen)
				if _, rerr := rand.Read(raw); rerr != nil {
					return fmt.Errorf("pwcrypto: csprng failed: %w", rerr)
				}
				source = "ephemeral_memory"
				keyPath = ""
			} else {
				return fmt.Errorf("pwcrypto: init vault keyfile: %w", err)
			}
		} else {
			source = "isolated_keyfile_0600"
		}
	} else {
		raw = make([]byte, masterKeyLen)
		if _, err = rand.Read(raw); err != nil {
			return fmt.Errorf("pwcrypto: csprng failed: %w", err)
		}
		source = "ephemeral_memory"
	}
	defer wipeBytes(raw)

	activeKM := deriveKeyMaterial(raw)
	ring := map[string]keyMaterial{
		activeKM.kid: activeKM,
	}

	// Load optional rotated previous keys for seamless verification & re-encryption.
	if prevEnv := strings.TrimSpace(os.Getenv("FBIWAF_MASTER_KEY_PREV")); prevEnv != "" {
		for _, part := range strings.Split(prevEnv, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if prevRaw, err := decodeMasterKey(part); err == nil {
				km := deriveKeyMaterial(prevRaw)
				wipeBytes(prevRaw)
				if _, exists := ring[km.kid]; !exists {
					ring[km.kid] = km
				}
			}
		}
	}
	if keyPath != "" {
		prevPath := keyPath + ".prev"
		if b, err := os.ReadFile(prevPath); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if prevRaw, err := decodeMasterKey(line); err == nil {
					km := deriveKeyMaterial(prevRaw)
					wipeBytes(prevRaw)
					if _, exists := ring[km.kid]; !exists {
						ring[km.kid] = km
					}
				}
			}
			wipeBytes(b)
		}
	}

	var cacheKey [32]byte
	_, _ = rand.Read(cacheKey[:])

	globalVault.active = activeKM
	globalVault.ring = ring
	globalVault.source = source
	globalVault.keyFilePath = keyPath
	globalVault.cacheKey = cacheKey
	globalVault.cacheMu.Lock()
	globalVault.proofCache = make(map[[32]byte]proofCacheEntry)
	globalVault.cacheMu.Unlock()
	globalVault.initialized = true
	return nil
}

// ensureInit guarantees a valid Master Key is loaded even in standalone tests.
func ensureInit() {
	globalVault.mu.RLock()
	ready := globalVault.initialized
	globalVault.mu.RUnlock()
	if ready {
		return
	}
	// If env vars or FBIWAF_DATA_DIR are set, use them; otherwise use ephemeral memory key.
	dataDir := strings.TrimSpace(os.Getenv("FBIWAF_DATA_DIR"))
	_ = Init(dataDir)
}

// Status returns non-sensitive cryptographic posture for API & UI display.
func Status() VaultStatus {
	ensureInit()
	globalVault.mu.RLock()
	defer globalVault.mu.RUnlock()
	rotated := len(globalVault.ring) - 1
	if rotated < 0 {
		rotated = 0
	}
	return VaultStatus{
		Suite:            "Argon2id + HMAC-SHA512 Pepper + AES-256-GCM AEAD",
		EnvelopeVersion:  "fbi-mil-v1",
		KDF:              "RFC 9106 Argon2id",
		MemoryKiB:        DefaultMemoryKiB,
		TimeCost:         DefaultTimeCost,
		Threads:          DefaultThreads,
		PepperAlgorithm:  "HKDF-SHA256 / HMAC-SHA512 (256-bit key-split)",
		EnvelopeCipher:   "AES-256-GCM (96-bit nonce, parameter-bound AAD)",
		ActiveKeyID:      globalVault.active.kid,
		KeySource:        globalVault.source,
		KeyIsolated:      globalVault.source != "",
		RotatedKeyCount:  rotated,
		MemoryZeroized:   true,
		MaxPasswordBytes: MaxPasswordBytes,
	}
}

// IsMilitaryEnvelope reports whether s uses the $fbi-mil$v1$ encrypted vault format.
func IsMilitaryEnvelope(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), EnvelopePrefix)
}

// ValidateEnvelope verifies syntax and anti-DoS KDF parameter bounds without computing Argon2id.
func ValidateEnvelope(s string) error {
	_, err := parseEnvelope(strings.TrimSpace(s))
	return err
}

// Seal hashes plain with Pepper + Argon2id and seals the digest inside an AES-256-GCM envelope.
func Seal(plain string, params Params) (string, error) {
	if len(plain) == 0 {
		return "", errors.New("密码不能为空")
	}
	if len(plain) > MaxPasswordBytes {
		return "", fmt.Errorf("密码长度超过 %d 字节上限", MaxPasswordBytes)
	}
	params = normalizeParams(params)
	ensureInit()

	globalVault.mu.RLock()
	km := globalVault.active
	globalVault.mu.RUnlock()

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成加密盐失败: %w", err)
	}
	defer wipeBytes(salt)

	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("生成 GCM Nonce 失败: %w", err)
	}
	defer wipeBytes(nonce)

	plainBytes := []byte(plain)
	defer wipeBytes(plainBytes)

	preKey := computePepperedInput(km.pepperKey[:], salt, plainBytes)
	defer wipeBytes(preKey)

	argon2Sem <- struct{}{}
	dk := Argon2idKey(preKey, salt, nil, nil, params.TimeCost, params.MemoryKiB, params.Threads, digestLen)
	<-argon2Sem
	defer wipeBytes(dk)

	saltB64 := base64.RawURLEncoding.EncodeToString(salt)
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	aad := buildAAD(km.kid, params, saltB64)

	block, err := aes.NewCipher(km.aeadKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, dk, aad)
	ctB64 := base64.RawURLEncoding.EncodeToString(ct)

	return fmt.Sprintf("%skid=%s$m=%d,t=%d,p=%d$%s$%s$%s",
		EnvelopePrefix, km.kid, params.MemoryKiB, params.TimeCost, params.Threads,
		saltB64, nonceB64, ctB64), nil
}

// Verify authenticates plain against a $fbi-mil$v1$ encrypted envelope.
// Returns (matched, needsUpgrade). needsUpgrade is true if the envelope was
// sealed with a rotated key or sub-production KDF parameters.
func Verify(stored, plain string) (bool, bool) {
	if len(plain) == 0 || len(plain) > MaxPasswordBytes {
		return false, false
	}
	trimmed := strings.TrimSpace(stored)
	env, err := parseEnvelope(trimmed)
	if err != nil {
		return false, false
	}
	ensureInit()

	globalVault.mu.RLock()
	km, hasKey := globalVault.ring[env.kid]
	activeKID := globalVault.active.kid
	cacheKey := globalVault.cacheKey
	globalVault.mu.RUnlock()

	if !hasKey {
		// Key unavailable: still perform dummy KDF work to avoid fast oracle.
		DummyVerify(plain)
		return false, false
	}

	// Fast keyed proof-cache check for already-verified Basic Auth API calls (60s TTL).
	// Failures are NEVER cached, and any change to stored envelope or Master Key invalidates the proof.
	proofKey := computeProofCacheKey(cacheKey[:], trimmed, plain)
	now := time.Now()
	globalVault.cacheMu.Lock()
	if ent, ok := globalVault.proofCache[proofKey]; ok {
		if now.Before(ent.expiresAt) {
			globalVault.cacheMu.Unlock()
			return true, ent.needsUpgrade
		}
		delete(globalVault.proofCache, proofKey)
	}
	globalVault.cacheMu.Unlock()

	block, err := aes.NewCipher(km.aeadKey[:])
	if err != nil {
		return false, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return false, false
	}

	aad := buildAAD(env.kid, env.params, env.saltB64)
	expectedDK, err := gcm.Open(nil, env.nonce, env.ct, aad)
	if err != nil || len(expectedDK) != digestLen {
		// AEAD integrity tag mismatch -> envelope tampered or wrong key.
		if expectedDK != nil {
			wipeBytes(expectedDK)
		}
		DummyVerify(plain)
		return false, false
	}
	defer wipeBytes(expectedDK)

	plainBytes := []byte(plain)
	defer wipeBytes(plainBytes)

	preKey := computePepperedInput(km.pepperKey[:], env.salt, plainBytes)
	defer wipeBytes(preKey)

	argon2Sem <- struct{}{}
	candidateDK := Argon2idKey(preKey, env.salt, nil, nil, env.params.TimeCost, env.params.MemoryKiB, env.params.Threads, digestLen)
	<-argon2Sem
	defer wipeBytes(candidateDK)

	if subtle.ConstantTimeCompare(candidateDK, expectedDK) != 1 {
		return false, false
	}
	needsUpgrade := env.kid != activeKID || env.params.MemoryKiB < DefaultMemoryKiB || env.params.TimeCost < DefaultTimeCost

	globalVault.cacheMu.Lock()
	if len(globalVault.proofCache) >= 128 {
		for k, v := range globalVault.proofCache {
			if now.After(v.expiresAt) {
				delete(globalVault.proofCache, k)
			}
		}
		if len(globalVault.proofCache) >= 128 {
			globalVault.proofCache = make(map[[32]byte]proofCacheEntry)
		}
	}
	globalVault.proofCache[proofKey] = proofCacheEntry{
		expiresAt:    now.Add(60 * time.Second),
		needsUpgrade: needsUpgrade,
	}
	globalVault.cacheMu.Unlock()
	return true, needsUpgrade
}

func computeProofCacheKey(cacheKey []byte, stored, plain string) [32]byte {
	mac := hmac.New(sha256.New, cacheKey)
	mac.Write([]byte("fbiwaf-proof-v1\x00"))
	mac.Write([]byte(stored))
	mac.Write([]byte{0})
	mac.Write([]byte(plain))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// DummyVerify performs a bounded Argon2id evaluation for missing/invalid accounts
// so attackers cannot distinguish unknown usernames from wrong passwords via timing.
func DummyVerify(plain string) {
	var salt [saltLen]byte
	for i := range salt {
		salt[i] = byte(i*17 + 3)
	}
	argon2Sem <- struct{}{}
	dk := Argon2idKey([]byte(plain), salt[:], nil, nil, MinTimeCost, MinMemoryKiB, 2, digestLen)
	<-argon2Sem
	wipeBytes(dk)
}

// ---- Internal helpers ----

type parsedEnvelope struct {
	kid     string
	params  Params
	saltB64 string
	salt    []byte
	nonce   []byte
	ct      []byte
}

func parseEnvelope(s string) (*parsedEnvelope, error) {
	if !strings.HasPrefix(s, EnvelopePrefix) {
		return nil, errors.New("不是 $fbi-mil$v1$ 军工级加密凭据格式")
	}
	rest := strings.TrimPrefix(s, EnvelopePrefix)
	parts := strings.Split(rest, "$")
	if len(parts) != 5 {
		return nil, errors.New("加密凭据段数非法")
	}

	// 1) kid=<8-hex>
	if !strings.HasPrefix(parts[0], "kid=") {
		return nil, errors.New("缺少密钥指纹 kid")
	}
	kid := strings.TrimPrefix(parts[0], "kid=")
	if len(kid) != 8 {
		return nil, errors.New("密钥指纹 kid 长度非法")
	}
	if _, err := hex.DecodeString(kid); err != nil {
		return nil, errors.New("密钥指纹 kid 格式非法")
	}

	// 2) m=<mem>,t=<time>,p=<threads>
	params, err := parseParams(parts[1])
	if err != nil {
		return nil, err
	}

	// 3) salt, nonce, ct
	salt, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(salt) != saltLen {
		return nil, errors.New("加密盐长度或编码非法")
	}
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
	if err != nil || len(nonce) != nonceLen {
		return nil, errors.New("GCM Nonce 长度或编码非法")
	}
	ct, err := base64.RawURLEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(ct) != digestLen+gcmTagLen {
		return nil, errors.New("AES-GCM 密文长度或编码非法")
	}

	return &parsedEnvelope{
		kid:     strings.ToLower(kid),
		params:  params,
		saltB64: parts[2],
		salt:    salt,
		nonce:   nonce,
		ct:      ct,
	}, nil
}

func parseParams(spec string) (Params, error) {
	kvs := strings.Split(spec, ",")
	if len(kvs) != 3 {
		return Params{}, errors.New("Argon2id 参数段格式非法")
	}
	var m, t, p uint64
	var hasM, hasT, hasP bool
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return Params{}, errors.New("Argon2id 参数项非法")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return Params{}, errors.New("Argon2id 参数值非法")
		}
		switch k {
		case "m":
			m, hasM = n, true
		case "t":
			t, hasT = n, true
		case "p":
			p, hasP = n, true
		default:
			return Params{}, errors.New("未知 Argon2id 参数项")
		}
	}
	if !hasM || !hasT || !hasP {
		return Params{}, errors.New("Argon2id 参数不完整")
	}
	if uint32(m) < MinMemoryKiB || uint32(m) > MaxMemoryKiB {
		return Params{}, fmt.Errorf("Argon2id 内存参数 m=%d 超出安全边界 [%d,%d]", m, MinMemoryKiB, MaxMemoryKiB)
	}
	if uint32(t) < MinTimeCost || uint32(t) > MaxTimeCost {
		return Params{}, fmt.Errorf("Argon2id 迭代参数 t=%d 超出安全边界 [%d,%d]", t, MinTimeCost, MaxTimeCost)
	}
	if p < uint64(MinThreads) || p > uint64(MaxThreads) {
		return Params{}, fmt.Errorf("Argon2id 并行参数 p=%d 超出安全边界 [%d,%d]", p, MinThreads, MaxThreads)
	}
	return Params{MemoryKiB: uint32(m), TimeCost: uint32(t), Threads: uint8(p)}, nil
}

func normalizeParams(p Params) Params {
	if p.MemoryKiB == 0 {
		p.MemoryKiB = DefaultMemoryKiB
	}
	if p.TimeCost == 0 {
		p.TimeCost = DefaultTimeCost
	}
	if p.Threads == 0 {
		p.Threads = DefaultThreads
	}
	if p.MemoryKiB < MinMemoryKiB {
		p.MemoryKiB = MinMemoryKiB
	}
	if p.MemoryKiB > MaxMemoryKiB {
		p.MemoryKiB = MaxMemoryKiB
	}
	if p.TimeCost < MinTimeCost {
		p.TimeCost = MinTimeCost
	}
	if p.TimeCost > MaxTimeCost {
		p.TimeCost = MaxTimeCost
	}
	if p.Threads < MinThreads {
		p.Threads = MinThreads
	}
	if p.Threads > MaxThreads {
		p.Threads = MaxThreads
	}
	return p
}

func buildAAD(kid string, p Params, saltB64 string) []byte {
	return []byte(fmt.Sprintf("fbi-mil-v1|%s|argon2id|m=%d,t=%d,p=%d|%s",
		kid, p.MemoryKiB, p.TimeCost, p.Threads, saltB64))
}

func computePepperedInput(pepperKey, salt, plain []byte) []byte {
	mac := hmac.New(sha512.New, pepperKey)
	mac.Write([]byte("fbiwaf-pw-v1\x00"))
	mac.Write(salt)
	mac.Write([]byte{0})
	mac.Write(plain)
	return mac.Sum(nil)
}

// deriveKeyMaterial derives independent Pepper and AES-256-GCM keys via RFC 5869 HKDF-SHA256.
func deriveKeyMaterial(master []byte) keyMaterial {
	var km keyMaterial
	kidHash := sha256.Sum256(append([]byte("fbiwaf-kid-v1:"), master...))
	km.kid = hex.EncodeToString(kidHash[:4])

	prk := hkdfExtractSHA256([]byte("fbiwaf-pw-vault-salt-v1"), master)
	defer wipeBytes(prk)

	pKey := hkdfExpandSHA256(prk, []byte("fbiwaf-pw-pepper-v1"), 32)
	aKey := hkdfExpandSHA256(prk, []byte("fbiwaf-pw-aead-v1"), 32)
	copy(km.pepperKey[:], pKey)
	copy(km.aeadKey[:], aKey)
	wipeBytes(pKey)
	wipeBytes(aKey)
	return km
}

func hkdfExtractSHA256(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandSHA256(prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var prev []byte
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	res := make([]byte, length)
	copy(res, out[:length])
	wipeBytes(out)
	wipeBytes(prev)
	return res
}

func decodeMasterKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == masterKeyLen {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == masterKeyLen {
			return b, nil
		}
	}
	return nil, errors.New("Master Key 必须为 32 字节（64 位十六进制或 Base64 编码）")
}

func loadOrCreateKeyFile(path string, allowCreate bool) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		raw, decErr := decodeMasterKey(string(b))
		wipeBytes(b)
		if decErr != nil {
			return nil, fmt.Errorf("密钥文件 %s 格式非法: %w", path, decErr)
		}
		return raw, nil
	} else if !errors.Is(err, os.ErrNotExist) || !allowCreate {
		return nil, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	raw := make([]byte, masterKeyLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	encoded := []byte(hex.EncodeToString(raw) + "\n")
	defer wipeBytes(encoded)

	tmpFile, err := os.CreateTemp(dir, ".master.key.tmp-*")
	if err != nil {
		wipeBytes(raw)
		return nil, err
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		wipeBytes(raw)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return nil, err
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		cleanup()
		return nil, err
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		wipeBytes(raw)
		return nil, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		wipeBytes(raw)
		return nil, err
	}
	return raw, nil
}
