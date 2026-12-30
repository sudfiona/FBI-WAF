package fusion

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
)

// DLPPolicy configures httpwaf2.0-grade multi-category response sensitive data masking.
type DLPPolicy struct {
	Enabled        bool `json:"enabled"`
	MaskPhoneCN    bool `json:"mask_phone_cn"`
	MaskIDCardCN   bool `json:"mask_idcard_cn"`
	StrictChecksum bool `json:"strict_checksum"` // verify ISO 7064 ID card & Luhn bank card
	MaskBankCard   bool `json:"mask_bank_card"`
	MaskEmail      bool `json:"mask_email"`
	MaskCloudKey   bool `json:"mask_cloud_key"`
	MaskPrivateKey bool `json:"mask_private_key"`
	MaskJWT        bool `json:"mask_jwt"`
}

// DefaultDLPPolicy returns safe, high-precision masking defaults.
func DefaultDLPPolicy() DLPPolicy {
	return DLPPolicy{
		Enabled:        true,
		MaskPhoneCN:    true,
		MaskIDCardCN:   true,
		StrictChecksum: true,
		MaskBankCard:   true,
		MaskEmail:      false,
		MaskCloudKey:   true,
		MaskPrivateKey: true,
		MaskJWT:        false,
	}
}

var (
	dlpMu     sync.RWMutex
	activeDLP = DefaultDLPPolicy()

	reDLPPhone  = regexp.MustCompile(`1[3-9][0-9]{9}`)
	reDLPIDCard = regexp.MustCompile(`[1-9][0-9]{5}(19|20)[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]`)
	reDLPBank   = regexp.MustCompile(`[3-6][0-9]{15,18}`)
	reDLPEmail  = regexp.MustCompile(`[A-Za-z0-9._%+\-]{2,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reDLPCloud  = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{16,24}|AKID[0-9A-Za-z]{32})\b`)
	reDLPPriv   = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	reDLPJWT    = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)
)

// ActiveDLPPolicy returns the current global DLP masking configuration.
func ActiveDLPPolicy() DLPPolicy {
	dlpMu.RLock()
	defer dlpMu.RUnlock()
	return activeDLP
}

// SetDLPPolicy updates the active global DLP masking configuration.
func SetDLPPolicy(p DLPPolicy) DLPPolicy {
	dlpMu.Lock()
	activeDLP = p
	dlpMu.Unlock()
	return p
}

// ScanResponseWithDLP scans and optionally masks configured PII/secret categories
// with ISO 7064 (ID card) and Luhn (bank card) validation to eliminate false masking.
func ScanResponseWithDLP(r HTTPResponseContext, pol DLPPolicy) ResponseScanResult {
	out := ResponseScanResult{
		TraceID:    r.TraceID,
		Verdict:    Allow,
		Evidences:  []Evidence{},
		MaskedBody: append([]byte(nil), r.Body...),
	}
	if !pol.Enabled || len(r.Body) == 0 {
		return out
	}

	addEv := func(cat, reason string) {
		if len(out.Evidences) < maxResponseEvidences {
			out.Evidences = append(out.Evidences, Evidence{
				Source:     ModuleResponseScan,
				AttackType: "dlp_" + cat,
				Confidence: 0.9,
				Reason:     reason,
			})
		}
	}

	// 1) Private key blocks (replace whole secret body)
	if pol.MaskPrivateKey && bytes.Contains(out.MaskedBody, []byte("PRIVATE KEY-----")) {
		if locs := reDLPPriv.FindAllIndex(out.MaskedBody, 16); len(locs) > 0 {
			for range locs {
				addEv("private_key", "响应包含私钥块 (PRIVATE KEY)")
			}
			if r.EnableMaskSensitive {
				out.MaskedBody = reDLPPriv.ReplaceAll(out.MaskedBody, []byte("[REDACTED-PRIVATE-KEY]"))
			}
		}
	}

	// 2) Cloud AccessKey IDs (AWS AKIA / Aliyun LTAI / Tencent AKID)
	if pol.MaskCloudKey {
		for _, loc := range reDLPCloud.FindAllIndex(out.MaskedBody, 32) {
			addEv("cloud_key", "响应包含云平台访问密钥 (AccessKey)")
			if r.EnableMaskSensitive {
				maskRange(out.MaskedBody, loc[0]+4, loc[1]-4)
			}
		}
	}

	// 3) JWT tokens
	if pol.MaskJWT && bytes.Contains(out.MaskedBody, []byte("eyJ")) {
		for _, loc := range reDLPJWT.FindAllIndex(out.MaskedBody, 32) {
			addEv("jwt", "响应包含 JWT 凭据令牌")
			if r.EnableMaskSensitive {
				maskRange(out.MaskedBody, loc[0]+8, loc[1]-6)
			}
		}
	}

	// 4) 18-digit CN ID Card (optional ISO 7064 MOD 11-2 checksum verification)
	if pol.MaskIDCardCN {
		for _, loc := range reDLPIDCard.FindAllIndex(out.MaskedBody, 64) {
			a, b := loc[0], loc[1]
			if digitNeighbor(out.MaskedBody, a, b) {
				continue
			}
			if pol.StrictChecksum && !ValidCNIDCard(string(out.MaskedBody[a:b])) {
				continue
			}
			addEv("id_card", "响应包含 18 位中国居民身份证号")
			if r.EnableMaskSensitive {
				maskRange(out.MaskedBody, a+3, b-4)
			}
		}
	}

	// 5) Bank card numbers (optional Luhn verification)
	if pol.MaskBankCard {
		for _, loc := range reDLPBank.FindAllIndex(out.MaskedBody, 64) {
			a, b := loc[0], loc[1]
			if digitNeighbor(out.MaskedBody, a, b) {
				continue
			}
			if pol.StrictChecksum && !ValidLuhn(string(out.MaskedBody[a:b])) {
				continue
			}
			addEv("bank_card", "响应包含银行卡号 (Luhn 校验通过)")
			if r.EnableMaskSensitive {
				maskRange(out.MaskedBody, a+4, b-4)
			}
		}
	}

	// 6) CN Mobile Phone numbers
	if pol.MaskPhoneCN {
		for _, loc := range reDLPPhone.FindAllIndex(out.MaskedBody, 64) {
			a, b := loc[0], loc[1]
			if digitNeighbor(out.MaskedBody, a, b) {
				continue
			}
			addEv("phone", "响应包含中国大陆手机号")
			if r.EnableMaskSensitive {
				maskRange(out.MaskedBody, a+3, b-4)
			}
		}
	}

	// 7) Email addresses
	if pol.MaskEmail && bytes.Contains(out.MaskedBody, []byte("@")) {
		for _, loc := range reDLPEmail.FindAllIndex(out.MaskedBody, 64) {
			a, b := loc[0], loc[1]
			at := bytes.IndexByte(out.MaskedBody[a:b], '@')
			if at <= 1 {
				continue
			}
			addEv("email", "响应包含电子邮箱地址")
			if r.EnableMaskSensitive {
				maskRange(out.MaskedBody, a+1, a+at)
			}
		}
	}

	return out
}

func maskRange(buf []byte, start, end int) {
	if start < 0 {
		start = 0
	}
	if end > len(buf) {
		end = len(buf)
	}
	for i := start; i < end; i++ {
		buf[i] = '*'
	}
}

func digitNeighbor(buf []byte, a, b int) bool {
	if a > 0 && buf[a-1] >= '0' && buf[a-1] <= '9' {
		return true
	}
	if b < len(buf) && buf[b] >= '0' && buf[b] <= '9' {
		return true
	}
	return false
}

// ValidLuhn checks ISO/IEC 7812 Luhn checksum for payment card numbers.
func ValidLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		n := int(c - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// ValidCNIDCard validates an 18-digit mainland China resident ID via ISO 7064 MOD 11-2.
func ValidCNIDCard(id string) bool {
	if len(id) != 18 {
		return false
	}
	weights := [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	checkMap := "10X98765432"
	sum := 0
	for i := 0; i < 17; i++ {
		c := id[i]
		if c < '0' || c > '9' {
			return false
		}
		sum += int(c-'0') * weights[i]
	}
	want := checkMap[sum%11]
	got := strings.ToUpper(id[17:18])[0]
	return got == want
}
