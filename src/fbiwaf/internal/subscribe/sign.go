package subscribe

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrSignatureMissing is returned when signature verification was requested but
// the manifest carries no signature at all.
var ErrSignatureMissing = errors.New("manifest 未携带 signature 字段")

// ErrSignatureInvalid is returned when a signature is present but does not
// verify against the configured public key.
var ErrSignatureInvalid = errors.New("manifest 签名校验失败")

// CanonicalJSON returns the byte sequence the publisher is expected to sign:
// the manifest with the "signature" member removed, object keys sorted, no
// insignificant whitespace, and number literals preserved exactly as written
// (json.Number keeps e.g. 67108864 from being reformatted as 6.7108864e+07).
//
// Both sides must agree on this form, so it is spelled out here rather than
// left to json.Marshal of a decoded map:
//
//  1. decode with UseNumber
//  2. delete the "signature" key
//  3. re-encode with sorted keys and HTML escaping disabled
func CanonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("canonical json: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("canonical json: 顶层必须是对象")
	}
	delete(obj, "signature")

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, fmt.Errorf("canonical json: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// VerifyManifest checks the signature embedded in the manifest
// ("signature" member, base64) against pub, over CanonicalJSON of the same
// document. It is the form the contract specifies.
func VerifyManifest(raw []byte, pub ed25519.PublicKey) error {
	var probe struct {
		Signature *string `json:"signature"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &probe); err != nil {
		return fmt.Errorf("manifest 解析失败: %w", err)
	}
	if probe.Signature == nil || strings.TrimSpace(*probe.Signature) == "" {
		return ErrSignatureMissing
	}
	sig, err := decodeSignature(*probe.Signature)
	if err != nil {
		return err
	}
	body, err := CanonicalJSON(raw)
	if err != nil {
		return err
	}
	return VerifySignature(body, sig, pub)
}

// VerifySignature checks an Ed25519 signature over canonical bytes.
// sig is the raw 64-byte signature (decoding of hex/base64 happens in
// decodeSignature and ParseSignature).
func VerifySignature(canonical, sig []byte, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("公钥长度 %d 非法，应为 %d", len(pub), ed25519.PublicKeySize)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("签名长度 %d 非法，应为 %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return ErrSignatureInvalid
	}
	return nil
}

// ParseSignature accepts a base64 (standard, raw or URL-safe) or hex encoded
// signature of any length; the length check happens in VerifySignature so that
// the caller gets one clear error.
func ParseSignature(s string) ([]byte, error) {
	return decodeSignature(s)
}

// Sign produces the detached signature for a payload using priv. Tests and the
// publisher side use it; the updater only ever verifies.
func Sign(payload []byte, priv ed25519.PrivateKey) []byte {
	return ed25519.Sign(priv, payload)
}

// SignManifest returns the base64 signature a manifest of this body should
// carry, computed exactly the way VerifyManifest expects.
func SignManifest(raw []byte, priv ed25519.PrivateKey) (string, error) {
	body, err := CanonicalJSON(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body)), nil
}

// ParsePublicKey accepts a hex or base64 encoded 32-byte Ed25519 public key,
// which is the form config files and the admin UI exchange. Raw 32-byte key
// material is accepted as-is as well.
func ParsePublicKey(b []byte) (ed25519.PublicKey, error) {
	if len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), b...)), nil
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil, errors.New("公钥为空")
	}
	if len(s) == ed25519.PublicKeySize*2 {
		if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, fmt.Errorf("无法解析公钥（期望 %d 字节的 hex 或 base64）", ed25519.PublicKeySize)
}

func decodeSignature(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrSignatureMissing
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("签名无法解码为 hex 或 base64")
}
