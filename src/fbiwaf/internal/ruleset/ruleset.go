package ruleset

import "embed"

// Files holds the built-in rule files.
//
//go:embed rules/*.conf
var Files embed.FS

// Load returns every built-in rule file body keyed by file name.
func Load() map[string]string {
	out := map[string]string{}
	entries, err := Files.ReadDir("rules")
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := Files.ReadFile("rules/" + e.Name())
		if err != nil {
			continue
		}
		out[e.Name()] = string(b)
	}
	return out
}
