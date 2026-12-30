package cmsprofile

import "testing"

func TestRegistryBuiltin26AndEvaluation(t *testing.T) {
	reg := NewRegistry()
	list := reg.List()
	if len(list) < 26 {
		t.Fatalf("expected at least 26 built-in CMS/OA/Middleware profiles, got %d", len(list))
	}
	if m := reg.Evaluate("/xmlrpc.php", nil); m == nil || m.ProfileID != "wordpress" {
		t.Fatalf("expected wordpress profile hit, got %+v", m)
	}
	if m := reg.Evaluate("/actuator/heapdump", nil); m == nil || m.ProfileID != "spring_actuator" {
		t.Fatalf("expected spring_actuator profile hit, got %+v", m)
	}
	if m := reg.Evaluate("/api/v1/products", nil); m != nil {
		t.Fatalf("expected normal path to pass, got %+v", m)
	}
	// Disable wordpress globally and confirm pass
	if !reg.SetEnabled("wordpress", false) {
		t.Fatal("SetEnabled returned false")
	}
	if m := reg.Evaluate("/xmlrpc.php", nil); m != nil {
		t.Fatalf("expected disabled profile to pass, got %+v", m)
	}
	// Site-scoped override still enforces explicitly bound profile
	if m := reg.Evaluate("/xmlrpc.php", []string{"wordpress"}); m == nil {
		t.Fatal("expected site-scoped profile override to match")
	}
}
