package config

import (
	"fbiwaf/internal/fusion"
	"path/filepath"
	"testing"
)

func TestEvidenceProfileRequiresReliableJournal(t *testing.T) {
	p := fusion.PlanPolicy()
	c := Default()
	c.Sites = []Site{{ID: "site", Fusion: &p}}
	if ValidateEvidence(c) == nil {
		t.Fatal("profile without evidence path accepted")
	}
	c.Evidence.Path = filepath.Join(t.TempDir(), "journal.jsonl")
	if err := ValidateEvidence(c); err != nil {
		t.Fatal(err)
	}
	badID := *c
	badID.Sites = append([]Site(nil), c.Sites...)
	badID.Sites[0].ID = "商城"
	if ValidateEvidence(&badID) == nil {
		t.Fatal("journal-incompatible site identifier accepted")
	}
	for _, kind := range []string{"dynamic", "link_crypt", "mode", "capacity", "index"} {
		t.Run(kind, func(t *testing.T) {
			copy := *c
			copy.Sites = append([]Site(nil), c.Sites...)
			switch kind {
			case "dynamic":
				copy.Sites[0].Dynamic = true
			case "link_crypt":
				copy.Sites[0].LinkCrypt = true
			case "mode":
				copy.Evidence.FailureMode = "silent"
			case "capacity":
				copy.Evidence.MaxFileBytes = -1
			case "index":
				copy.Evidence.MaxIndexEntries = 1000001
			}
			if ValidateEvidence(&copy) == nil {
				t.Fatal("bad evidence config accepted")
			}
		})
	}
}
