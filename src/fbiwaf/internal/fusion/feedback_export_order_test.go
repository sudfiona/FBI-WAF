package fusion

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/ml"
)

func TestFeedbackExportDuplicateRepresentativePermutations(t *testing.T) {
	rows := []Sample{
		{ID: "a", Origin: "analyst", Label: "benign", Split: "train", Context: HTTPContext{URI: "/same?q=alpha"}},
		{ID: "z", Origin: "analyst", Label: "benign", Split: "train", Context: HTTPContext{URI: "/SAME?q=alpha"}},
		{ID: "b", Origin: "analyst", Label: "benign", Split: "train", Context: HTTPContext{URI: "/SAME?q=alpha"}},
		{ID: "regression", Origin: "exercise", Label: "malicious", Split: "test", Context: HTTPContext{URI: "/attack?q=union+select"}},
	}
	c := NewCenter(Options{})
	defer c.Close()
	var reference []byte
	var visit func(int)
	count := 0
	visit = func(index int) {
		if index < len(rows) {
			for i := index; i < len(rows); i++ {
				rows[index], rows[i] = rows[i], rows[index]
				visit(index + 1)
				rows[index], rows[i] = rows[i], rows[index]
			}
			return
		}
		c.mu.Lock()
		c.samples = append([]Sample(nil), rows...)
		c.mu.Unlock()
		d, err := c.ExportFeedback("stable", "permutation fixture", "internal", true)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Samples) != 2 || d.Samples[0].Input != "/SAME?q=alpha\n" || d.Samples[0].Source != "analyst:b" || d.Samples[1].Split != "regression" {
			t.Errorf("permutation %d selected noncanonical representative: %+v", count, d.Samples)
		}
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if reference == nil {
			reference = raw
		} else if string(raw) != string(reference) {
			t.Errorf("permutation %d changed dataset bytes", count)
		}
		count++
	}
	visit(0)
	if count != 24 {
		t.Fatal("missing permutations", count)
	}
}

func TestFeedbackExportDuplicateConflictsRemainRejected(t *testing.T) {
	for _, conflict := range []struct{ label, split string }{{"malicious", "train"}, {"benign", "test"}, {"malicious", "test"}} {
		for _, reverse := range []bool{false, true} {
			c := NewCenter(Options{})
			rows := []Sample{
				{ID: "b", Origin: "analyst", Label: "benign", Split: "train", Context: HTTPContext{URI: "/same"}},
				{ID: "a", Origin: "analyst", Label: "benign", Split: "train", Context: HTTPContext{URI: "/SAME"}},
				{ID: "z", Origin: "exercise", Label: conflict.label, Split: conflict.split, Context: HTTPContext{URI: "/SAME"}},
			}
			if reverse {
				rows[0], rows[2] = rows[2], rows[0]
			}
			c.samples = rows
			if _, err := c.ExportFeedback("conflict", "test", "internal", true); err == nil {
				t.Errorf("conflicting labels/partitions accepted: %+v", rows)
			}
			c.Close()
		}
	}
}

func TestFeedbackExportDuplicateArchiveReload(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	options := Options{FeedbackDir: dir, Now: func() time.Time { return now }}
	c := NewCenter(options)
	t.Cleanup(c.Close)
	for i := 0; i < 3; i++ {
		req := testCtx()
		req.URI = "/duplicate?q=normal"
		req.ClientIP = fmt.Sprintf("192.0.2.%d", i+1)
		if _, err := c.AddSample(req, "benign", "", "analyst", "train"); err != nil {
			t.Fatal(err)
		}
	}
	req := testCtx()
	req.URI = "/malicious?q=union+select"
	if _, err := c.AddSample(req, "malicious", "SQLI", "exercise", "test"); err != nil {
		t.Fatal(err)
	}
	// Every same-time live order is valid. Reverse the archive loader's ID
	// order to exercise a guaranteed difference, independent of random IDs.
	c.mu.Lock()
	sort.Slice(c.samples, func(i, j int) bool { return c.samples[i].ID > c.samples[j].ID })
	c.mu.Unlock()
	before, err := c.ExportFeedback("restart", "test", "internal", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Samples()) != 4 || len(before.Samples) != 2 {
		t.Fatal("exact request identities were lost or duplicates not coalesced")
	}
	c.Close()
	reloaded := NewCenter(options)
	defer reloaded.Close()
	if reloaded.FeedbackStatus()["healthy"] != true {
		t.Fatal(reloaded.FeedbackStatus())
	}
	after, err := reloaded.ExportFeedback("restart", "test", "internal", true)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(before)
	b2, _ := json.Marshal(after)
	if string(b1) != string(b2) {
		t.Fatal("duplicate representative changed across reload")
	}
	if err := ml.ValidateDataset(after); err != nil {
		t.Fatal(err)
	}
	for _, row := range after.Samples {
		if strings.Contains(row.Input, "192.0.2.") {
			t.Fatal("client attribution entered model input")
		}
	}
}
