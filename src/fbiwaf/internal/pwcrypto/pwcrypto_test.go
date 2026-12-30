package pwcrypto

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestBlake2bRFC7693 verifies our pure-Go BLAKE2b against RFC 7693 Appendix A ("abc").
func TestBlake2bRFC7693(t *testing.T) {
	got := hex.EncodeToString(blake2bSum(64, []byte("abc")))
	want := "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
		"7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
	if got != want {
		t.Fatalf("BLAKE2b('abc') mismatch:\n got: %s\nwant: %s", got, want)
	}
}

// TestArgon2idRFC9106Vector verifies our pure-Go Argon2id against the official
// RFC 9106 Section 5.3 Argon2id test vector:
// t=3, m=32 KiB, p=4, tagLen=32,
// password=0x01*32, salt=0x02*16, secret=0x03*8, ad=0x04*12
// expected tag: 0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659
func TestArgon2idRFC9106Vector(t *testing.T) {
	pass := bytes.Repeat([]byte{0x01}, 32)
	salt := bytes.Repeat([]byte{0x02}, 16)
	secret := bytes.Repeat([]byte{0x03}, 8)
	ad := bytes.Repeat([]byte{0x04}, 12)

	got := hex.EncodeToString(Argon2idKey(pass, salt, secret, ad, 3, 32, 4, 32))
	want := "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
	if got != want {
		t.Fatalf("RFC 9106 §5.3 Argon2id vector mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestVaultSealVerifyAndTamperDefense(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FBIWAF_MASTER_KEY", "")
	t.Setenv("FBIWAF_MASTER_KEY_FILE", "")
	t.Setenv("FBIWAF_MASTER_KEY_PREV", "")
	if err := Init(dir); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Verify isolated 0600 keyfile was created outside config.json
	keyFile := filepath.Join(dir, "vault", "master.key")
	info, err := os.Stat(keyFile)
	if err != nil {
		t.Fatalf("expected isolated keyfile at %s: %v", keyFile, err)
	}
	if info.Size() < 64 {
		t.Fatalf("unexpected keyfile size: %d", info.Size())
	}

	// Long passphrase (>72 bytes, impossible with legacy bcrypt) + Unicode
	pass := "Military-Grade-Passphrase-超越72字节限制-" + strings.Repeat("A9!x", 25)
	env, err := Seal(pass, TestFastParams())
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !IsMilitaryEnvelope(env) {
		t.Fatalf("expected $fbi-mil$v1$ prefix, got %q", env)
	}
	if err := ValidateEnvelope(env); err != nil {
		t.Fatalf("ValidateEnvelope: %v", err)
	}

	// Correct password verifies (needsUpgrade=true because TestFastParams < DefaultParams)
	ok, needsUp := Verify(env, pass)
	if !ok {
		t.Fatalf("Verify failed on valid password")
	}
	if !needsUp {
		t.Fatalf("expected needsUpgrade=true for sub-default params")
	}

	// Wrong password fails
	if ok, _ := Verify(env, pass+"x"); ok {
		t.Fatalf("Verify accepted wrong password")
	}

	// Production default params (64 MiB, t=3, p=4) verify with needsUpgrade=false
	prodEnv, err := Seal("Prod-Military-Secret!2026", DefaultParams())
	if err != nil {
		t.Fatalf("Seal prod: %v", err)
	}
	if ok, needsUp := Verify(prodEnv, "Prod-Military-Secret!2026"); !ok || needsUp {
		t.Fatalf("prod verify got ok=%v needsUp=%v, want true/false", ok, needsUp)
	}

	// Tampering with KDF parameters (anti-downgrade AAD check) MUST fail
	tamperedParam := strings.Replace(prodEnv, "m=65536", "m=16384", 1)
	if ok, _ := Verify(tamperedParam, "Prod-Military-Secret!2026"); ok {
		t.Fatalf("AEAD failed to reject tampered memory parameter")
	}

	// Tampering with ciphertext MUST fail
	tamperedCT := env[:len(env)-2] + "AA"
	if tamperedCT == env {
		tamperedCT = env[:len(env)-2] + "BB"
	}
	if ok, _ := Verify(tamperedCT, pass); ok {
		t.Fatalf("AEAD failed to reject tampered ciphertext")
	}

	// Anti-DoS parameter bomb rejection
	bomb := strings.Replace(env, "m=16384", "m=9999999", 1)
	if err := ValidateEnvelope(bomb); err == nil {
		t.Fatalf("ValidateEnvelope accepted OOM memory bomb")
	}
}

func TestVaultKeySplitAndRotation(t *testing.T) {
	key1 := strings.Repeat("11", 32) // 64 hex chars = 32 bytes
	key2 := strings.Repeat("22", 32)

	// Seal with key1 via memory-only env var (never touches disk)
	t.Setenv("FBIWAF_MASTER_KEY", key1)
	t.Setenv("FBIWAF_MASTER_KEY_PREV", "")
	if err := Init(""); err != nil {
		t.Fatalf("Init key1: %v", err)
	}
	if st := Status(); st.KeySource != "env_kms_memory_only" {
		t.Fatalf("expected env_kms_memory_only, got %q", st.KeySource)
	}
	env, err := Seal("TopSecret-ZeroTrust!99", TestFastParams())
	if err != nil {
		t.Fatal(err)
	}

	// Simulate attacker stealing config.json without key1 (using wrong key2)
	t.Setenv("FBIWAF_MASTER_KEY", key2)
	t.Setenv("FBIWAF_MASTER_KEY_PREV", "")
	if err := Init(""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Verify(env, "TopSecret-ZeroTrust!99"); ok {
		t.Fatalf("envelope verified without original Master Key!")
	}

	// Seamless key rotation: active=key2, prev=key1 -> verifies AND flags needsUpgrade=true
	t.Setenv("FBIWAF_MASTER_KEY", key2)
	t.Setenv("FBIWAF_MASTER_KEY_PREV", key1)
	if err := Init(""); err != nil {
		t.Fatal(err)
	}
	ok, needsUp := Verify(env, "TopSecret-ZeroTrust!99")
	if !ok || !needsUp {
		t.Fatalf("key rotation verify got ok=%v needsUp=%v, want true/true", ok, needsUp)
	}
}

func TestVaultConcurrency(t *testing.T) {
	t.Setenv("FBIWAF_MASTER_KEY", strings.Repeat("ab", 32))
	if err := Init(""); err != nil {
		t.Fatal(err)
	}
	env, err := Seal("Concurrent-Pass!2026", TestFastParams())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := Verify(env, "Concurrent-Pass!2026"); !ok {
				t.Errorf("concurrent verify failed")
			}
		}()
	}
	wg.Wait()
}

func TestInitReadOnlyDoesNotCreateKeyfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FBIWAF_MASTER_KEY", "")
	t.Setenv("FBIWAF_MASTER_KEY_FILE", "")
	t.Setenv("FBIWAF_MASTER_KEY_PREV", "")
	if err := InitReadOnly(dir); err != nil {
		t.Fatalf("InitReadOnly failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vault", "master.key")); !os.IsNotExist(err) {
		t.Fatalf("InitReadOnly must NOT create vault/master.key on disk")
	}
	if st := Status(); st.KeySource != "ephemeral_memory" {
		t.Fatalf("expected ephemeral_memory on missing keyfile in read-only mode, got %q", st.KeySource)
	}
}
