package fusion

import (
	"strings"
	"testing"
)

func TestDLPChecksumsAndMultiCategoryMasking(t *testing.T) {
	// Valid ISO 7064 CN ID synthetic test vector: 11010519900101123 + checksum
	// sum = 7+9+0+5+0+20+2+9+54+0+0+9+0+5+8+8+6 = 142, 142%11=10 -> checkMap[10]='2'
	validID := "110105199001011232"
	invalidID := "110105199001011230"
	if !ValidCNIDCard(validID) || ValidCNIDCard(invalidID) {
		t.Fatalf("unexpected ISO 7064 validation result")
	}

	// Valid Luhn synthetic test card (4111...1111) vs invalid
	validCard := "4111111111111111"
	invalidCard := "4111111111111112"
	if !ValidLuhn(validCard) || ValidLuhn(invalidCard) {
		t.Fatalf("unexpected Luhn validation result")
	}

	pol := DefaultDLPPolicy()
	pol.MaskEmail = true
	body := `{"phone":"13812345678","id":"` + validID + `","bad_id":"` + invalidID + `","card":"` + validCard + `","bad_card":"` + invalidCard + `","ak":"AKIAIOSFODNN7EXAMPLE","email":"alice@example.com"}`

	res := ScanResponseWithDLP(HTTPResponseContext{
		TraceID:             "trc-dlp-1",
		SiteID:              "shop",
		Body:                []byte(body),
		EnableMaskSensitive: true,
	}, pol)

	masked := string(res.MaskedBody)
	if strings.Contains(masked, "13812345678") || !strings.Contains(masked, "138****5678") {
		t.Fatalf("phone not masked: %s", masked)
	}
	if strings.Contains(masked, validID) || !strings.Contains(masked, invalidID) {
		t.Fatalf("expected valid ID masked and invalid ID untouched: %s", masked)
	}
	if strings.Contains(masked, validCard) || !strings.Contains(masked, invalidCard) {
		t.Fatalf("expected valid Luhn card masked and invalid card untouched: %s", masked)
	}
	if strings.Contains(masked, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("cloud key not masked: %s", masked)
	}
	if strings.Contains(masked, "alice@example.com") {
		t.Fatalf("email not masked: %s", masked)
	}
}
