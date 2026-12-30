package responsepage

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestPreparedCacheEvictsLeastRecent(t *testing.T) {
	var cache preparedCache
	configs := make([]Config, maxPreparedConfigs)
	for i := range configs {
		configs[i] = Config{BrandName: fmt.Sprintf("brand-%d", i), BlockHTML: "{{brand_name}}"}
		if _, err := cache.get(configs[i]); err != nil {
			t.Fatal(err)
		}
	}
	first, err := cache.get(configs[0]) // Refresh the oldest entry.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.get(Config{BrandName: "new-brand"}); err != nil {
		t.Fatal(err)
	}
	if len(cache.entries) != maxPreparedConfigs || cache.recent.Len() != maxPreparedConfigs {
		t.Fatal("compiled cache exceeded its hard bound")
	}
	if cache.entries[configs[1]] != nil || cache.entries[configs[0]] == nil {
		t.Fatal("cache did not evict the least recently used configuration")
	}
	if again, err := cache.get(configs[0]); err != nil || again != first {
		t.Fatal("cache hit did not reuse the immutable prepared configuration")
	}
	for i := 0; i < 100; i++ {
		if _, err := cache.get(Config{BrandName: fmt.Sprintf("churn-%d", i)}); err != nil {
			t.Fatal(err)
		}
		if len(cache.entries) != maxPreparedConfigs || cache.recent.Len() != maxPreparedConfigs {
			t.Fatal("cache/list grew during sustained eviction")
		}
	}
}

func TestPreparedCacheValidatesCompleteConfig(t *testing.T) {
	var cache preparedCache
	valid := Config{BrandName: "safe", BlockHTML: "{{brand_name}}"}
	if _, err := cache.get(valid); err != nil {
		t.Fatal(err)
	}
	invalid := []Config{valid, valid, valid, valid}
	invalid[0].SupportURL = "javascript:alert(1)"
	invalid[1].ErrorHTML = "{{unknown}}"
	invalid[2].ChallengeHTML = "<template>{{challenge}}</template>"
	invalid[3].AccentColor = "red"
	for _, config := range invalid {
		for attempt := 0; attempt < 2; attempt++ {
			if prepared, err := cache.get(config); err == nil || prepared != nil {
				t.Fatal("cached similar configuration bypassed validation")
			}
			if len(cache.entries) != 1 || cache.recent.Len() != 1 {
				t.Fatal("invalid configuration was retained")
			}
		}
	}
	changed := valid
	changed.FooterText = "changed"
	if _, err := cache.get(changed); err != nil || len(cache.entries) != 2 {
		t.Fatal("cache key omitted a complete configuration field")
	}
}

func TestPreparedCacheConcurrent(t *testing.T) {
	var cache preparedCache
	var workers sync.WaitGroup
	for worker := 0; worker < 48; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for iteration := 0; iteration < 15; iteration++ {
				config := Config{BrandName: fmt.Sprintf("brand-%d", (worker+iteration)%40), BlockHTML: "{{brand_name}} {{trace_id}}"}
				if _, err := cache.get(config); err != nil {
					t.Errorf("concurrent prepare: %v", err)
				}
				trace := fmt.Sprintf("trace-%d-%d", worker, iteration)
				page, err := Render(config, nil, "block", 403, trace, "")
				if err != nil || string(page) != config.BrandName+" "+trace {
					t.Errorf("concurrent template execution mixed request data: %q, %v", page, err)
				}
				widget := "<button>" + trace + "</button>"
				page, err = Render(Config{}, nil, "challenge", 200, trace, widget)
				if err != nil || strings.Count(string(page), widget) != 1 {
					t.Errorf("concurrent built-in execution mixed widget data: %v", err)
				}
			}
		}(worker)
	}
	workers.Wait()
	if len(cache.entries) != maxPreparedConfigs || cache.recent.Len() != maxPreparedConfigs {
		t.Fatal("concurrent cache insertions exceeded bound")
	}
}

func TestBuiltInTemplateReused(t *testing.T) {
	first, err := builtInTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if again, err := builtInTemplate(); err != nil || again != first {
			t.Fatal("built-in template was parsed again")
		}
	}
}

func BenchmarkRender(b *testing.B) {
	for _, test := range []struct {
		name, kind string
		config     Config
	}{
		{"default", "block", Config{}},
		{"custom", "block", Config{BlockHTML: "<main>{{brand_name}} {{title}} {{trace_id}}</main>"}},
		{"challenge", "challenge", Config{ChallengeHTML: "<main>{{title}} {{challenge}} {{trace_id}}</main>"}},
	} {
		b.Run(test.name, func(b *testing.B) {
			if _, err := Render(test.config, nil, test.kind, 403, "trace", "<button>Verify</button>"); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := Render(test.config, nil, test.kind, 403, "trace", "<button>Verify</button>"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkPreparedConfig(b *testing.B) {
	config := Config{
		BlockHTML: "<main>" + strings.Repeat("security ", 256) + "{{title}}</main>",
		ErrorHTML: "<main>{{title}} {{message}}</main>", ChallengeHTML: "<main>{{challenge}}</main>",
	}
	b.Run("cold", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := prepareConfig(config); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("cached", func(b *testing.B) {
		var cache preparedCache
		if _, err := cache.get(config); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := cache.get(config); err != nil {
				b.Fatal(err)
			}
		}
	})
}
