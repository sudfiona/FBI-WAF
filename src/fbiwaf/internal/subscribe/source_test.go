package subscribe

import "testing"

func TestAbsoluteSourcePathsAcrossPlatforms(t *testing.T) {
	for _, src := range []string{
		"/opt/feed/manifest.json", `C:\feed\manifest.json`, "C:/feed/manifest.json",
		`D:\feed with spaces\清单.json`, `\\server\share\manifest.json`,
	} {
		t.Run(src, func(t *testing.T) {
			if !IsAbsoluteSourcePath(src) {
				t.Fatalf("absolute local source not recognized: %q", src)
			}
			if err := ValidateSource(src); err != nil {
				t.Fatalf("ValidateSource: %v", err)
			}
			if err := ValidateRef(src); err != nil {
				t.Fatalf("ValidateRef: %v", err)
			}
		})
	}
	for _, src := range []string{"C:relative.json", `\rooted.json`, "relative/manifest.json", "ftp://feed/a", "https://feed/a", "/bad\x00path"} {
		if IsAbsoluteSourcePath(src) {
			t.Errorf("non-local-absolute source classified as a path: %q", src)
		}
	}
}

func TestSourceURLsRemainValidated(t *testing.T) {
	for _, src := range []string{"file:///C:/feed/manifest.json", "file:///opt/feed/manifest.json", "file://localhost/opt/feed/manifest.json", "https://feed.example/manifest.json"} {
		if err := ValidateSource(src); err != nil {
			t.Errorf("supported source %q rejected: %v", src, err)
		}
	}
	for _, src := range []string{"ftp://feed/a", "https://", "C:relative.json", "/bad\x00path"} {
		if err := ValidateSource(src); err == nil {
			t.Errorf("invalid source accepted: %q", src)
		}
	}
	for _, ref := range []string{"../escape.conf", `..\escape.conf`, "ftp://feed/a"} {
		if err := ValidateRef(ref); err == nil {
			t.Errorf("unsafe reference accepted: %q", ref)
		}
	}
}
