package config

import "testing"

func TestPolicyStateConfiguration(t *testing.T) {
	c := Default()
	if err := ValidatePolicyState(c); err != nil {
		t.Fatal(err)
	}
	c.PolicyStateDir = t.TempDir()
	if err := ValidatePolicyState(c); err != nil {
		t.Fatal(err)
	}
	c.PolicySync.Enabled = true
	if ValidatePolicyState(c) == nil {
		t.Fatal("consumer enabled controller storage")
	}
	c.PolicySync.Enabled = false
	c.FeedbackDir = c.PolicyStateDir
	if ValidatePolicyState(c) == nil {
		t.Fatal("mixed feedback and policy directories")
	}
	c.FeedbackDir = ""
	c.PolicyStateDir = "bad\npath"
	if ValidatePolicyState(c) == nil {
		t.Fatal("accepted control character")
	}
}
