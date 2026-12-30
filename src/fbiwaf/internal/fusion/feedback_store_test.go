package fusion

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fbiwaf/internal/ml"
)

func TestFeedbackArchiveRecoveryAndExpiry(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	o := Options{FeedbackDir: dir, Now: func() time.Time { return now }, FeedbackTTL: time.Hour}
	c := NewCenter(o)
	req := testCtx()
	req.Headers = map[string]string{"Content-Type": "application/json", "Authorization": "secret-auth"}
	req.RawBody = []byte(`{"password":"secret-password","q":"normal quoted text"}`)
	req.URI = "/search?token=secret-token&q=normal"
	req.RawPath = "/search?token=secret-path"
	req.Session.SessionID = "secret-session"
	p := testPolicy()
	result := result(ModuleSemanticEngine, .95, RiskHigh)
	c.DetectWithPolicy(context.Background(), req, p, []Result{result})
	id := c.Alerts()[0].ID
	if err := c.MarkAlert(id, "false_positive", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if err := c.MarkAlert(id, "false_positive", "reviewed again"); err != nil {
		t.Fatal(err)
	}
	if len(c.Samples()) != 1 {
		t.Fatal("repeated mark duplicated sample")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatal("archive count", len(entries))
	}
	raw, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-auth", "secret-password", "secret-token", "secret-path", "secret-session"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("credential archived", secret)
		}
	}
	c.Close()
	c = NewCenter(o)
	defer c.Close()
	if c.FeedbackStatus()["healthy"] != true || len(c.Samples()) != 1 {
		t.Fatal(c.FeedbackStatus())
	}
	req.ClientPort = "54321"
	req.Session.RequestCountWindow = 500
	req.Session.LastSeenTS = now.Unix()
	if got := c.DetectWithPolicy(context.Background(), req, p, []Result{result}); got.Verdict != Allow {
		t.Fatal("allow not recovered", got)
	}
	now = now.Add(2 * time.Hour)
	if got := c.DetectWithPolicy(context.Background(), req, p, []Result{result}); got.Verdict != Block {
		t.Fatal("expired allow survived", got)
	}
}

func TestFeedbackWriteFailureDoesNotAllowOrLabel(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archive")
	c := NewCenter(Options{FeedbackDir: dir})
	defer c.Close()
	// Replace the verified test directory with a regular file to force writes to fail.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	req := testCtx()
	p := testPolicy()
	r := result(ModuleSemanticEngine, .95, RiskHigh)
	c.DetectWithPolicy(context.Background(), req, p, []Result{r})
	id := c.Alerts()[0].ID
	if err := c.MarkAlert(id, "false_positive", ""); err == nil {
		t.Fatal("accepted failed archive")
	}
	if got := c.FeedbackStatus()["healthy"]; got != false {
		t.Fatalf("runtime archive write failure reported healthy: %+v", c.FeedbackStatus())
	}
	if len(c.Samples()) != 0 || c.Alerts()[0].FalsePositive {
		t.Fatal("partial label after archive failure")
	}
	if got := c.DetectWithPolicy(context.Background(), req, p, []Result{r}); got.Verdict != Block {
		t.Fatal("failed archive granted allow", got)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal("remove injected blocking file", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal("restore archive directory", err)
	}
	if err := c.MarkAlert(id, "false_positive", "retry after storage recovery"); err != nil {
		t.Fatal("feedback write did not recover after storage repair", err)
	}
	if got := c.FeedbackStatus()["healthy"]; got != true || len(c.Samples()) != 1 || !c.Alerts()[0].FalsePositive {
		t.Fatalf("feedback health/label did not recover atomically: status=%+v samples=%d alerts=%+v", c.FeedbackStatus(), len(c.Samples()), c.Alerts())
	}
	if got := c.DetectWithPolicy(context.Background(), req, p, []Result{r}); got.BlockReason != "temporary sample allow rule" {
		t.Fatal("recovered archive did not grant its committed exact allow", got)
	}
}

func TestFeedbackCorruptRecoveryPublishesNoAllows(t *testing.T) {
	dir := t.TempDir()
	c := NewCenter(Options{FeedbackDir: dir})
	req := testCtx()
	p := testPolicy()
	c.DetectWithPolicy(context.Background(), req, p, []Result{result(ModuleSemanticEngine, .95, RiskHigh)})
	if _, err := c.MarkFalsePositive(c.Alerts()[0].ID); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := os.WriteFile(filepath.Join(dir, "zzz.json"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	c = NewCenter(Options{FeedbackDir: dir})
	defer c.Close()
	if c.FeedbackStatus()["healthy"] != false || len(c.Samples()) != 0 {
		t.Fatal("partial corrupt recovery", c.FeedbackStatus())
	}
	if _, err := c.AddSample(req, "malicious", "SQLI", "analyst", "test"); err == nil {
		t.Fatal("corrupt archive accepted write")
	}
}

func TestFeedbackExportIsModeltoolCompatibleAndHeldOut(t *testing.T) {
	c := NewCenter(Options{FeedbackDir: t.TempDir()})
	defer c.Close()
	req := testCtx()
	req.URI = "/normal?q=hello"
	if _, err := c.AddSample(req, "benign", "", "analyst", "train"); err != nil {
		t.Fatal(err)
	}
	req.TraceID = "missed"
	req.URI = "/search?q=union+select"
	if _, err := c.AddSample(req, "malicious", "SQLI", "exercise", "test"); err != nil {
		t.Fatal(err)
	}
	d, err := c.ExportFeedback("feedback-v1", "controlled test", "internal-only", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := ml.ValidateDataset(d); err != nil {
		t.Fatal(err)
	}
	if len(d.Samples) != 2 || d.Samples[1].Split != "regression" {
		t.Fatal(d)
	}
	raw, _ := json.Marshal(d)
	path := filepath.Join(t.TempDir(), "dataset.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ml.ReadDataset(path); err != nil {
		t.Fatal(err)
	}
}

func TestFeedbackExportStableAcrossArchiveReloadWithEqualTimestamps(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	newCenter := func() *Center {
		return NewCenter(Options{FeedbackDir: dir, Now: func() time.Time { return now }})
	}
	c := newCenter()
	for _, row := range []struct{ uri, label, split string }{
		{"/z?q=last", "benign", "train"},
		{"/a?q=first", "malicious", "test"},
	} {
		req := testCtx()
		req.URI = row.uri
		if _, err := c.AddSample(req, row.label, "test", "fixed-clock", row.split); err != nil {
			t.Fatal(err)
		}
	}
	d1, err := c.ExportFeedback("stable", "test", "internal", true)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c = newCenter()
	defer c.Close()
	d2, err := c.ExportFeedback("stable", "test", "internal", true)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(d1)
	b2, _ := json.Marshal(d2)
	if string(b1) != string(b2) {
		t.Fatalf("export changed after reload:\n%s\n%s", b1, b2)
	}
}

func TestFeedbackCapacityAndUnknownBodyPrivacy(t *testing.T) {
	c := NewCenter(Options{FeedbackDir: t.TempDir(), SampleCapacity: 1})
	defer c.Close()
	req := testCtx()
	req.RawBody = []byte("opaque secret")
	if _, err := c.AddSample(req, "malicious", "CMD", "exercise", "test"); err != nil {
		t.Fatal(err)
	}
	if len(c.Samples()[0].Context.RawBody) != 0 {
		t.Fatal("unstructured body persisted")
	}
	req.TraceID = "another"
	req.URI = "/other"
	if _, err := c.AddSample(req, "malicious", "CMD", "exercise", "test"); err == nil {
		t.Fatal("archive silently evicted data")
	}
}

func TestFeedbackDropsFlattenedCookieAndNestedSecretMirrors(t *testing.T) {
	req := testCtx()
	req.URI = "/search?q=normal"
	req.Headers = map[string]string{"Cookie": "sid=secret-cookie; custom=secret-custom", "Content-Type": "application/json"}
	req.Headers["Referer"] = "https://app/reset?token=secret-reset"
	req.RawBody = []byte(`{"password":{"value":"secret-nested"},"normal":"kept"}`)
	req.DecodedParams = map[string]string{"sid": "secret-cookie", "custom": "secret-custom", "value": "secret-nested", "__raw_body": "opaque-secret"}
	raw, _ := json.Marshal(sanitizeSample(req))
	for _, secret := range []string{"secret-cookie", "secret-custom", "secret-nested", "opaque-secret", "secret-reset"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("mirrored secret retained", secret)
		}
	}
	got := sanitizeSample(req)
	if got.DecodedParams["normal"] != "kept" || got.DecodedParams["q"] != "normal" {
		t.Fatal("safe structured inputs lost", got)
	}
}

func TestFeedbackDirectorySyncFailureReportsCommittedState(t *testing.T) {
	old := syncFeedbackDirectory
	syncFeedbackDirectory = func(string) error { return errors.New("injected directory sync failure") }
	t.Cleanup(func() { syncFeedbackDirectory = old })
	dir := t.TempDir()
	c := NewCenter(Options{FeedbackDir: dir})
	req := testCtx()
	p := testPolicy()
	c.DetectWithPolicy(context.Background(), req, p, []Result{result(ModuleSemanticEngine, .95, RiskHigh)})
	if _, err := c.MarkFalsePositive(c.Alerts()[0].ID); err != nil {
		t.Fatal("committed rename was reported rejected", err)
	}
	if c.FeedbackStatus()["directory_sync_failed"] != true || c.FeedbackStatus()["power_loss_durable"] != false {
		t.Fatal(c.FeedbackStatus())
	}
	if got := c.DetectWithPolicy(context.Background(), req, p, nil); got.BlockReason != "temporary sample allow rule" {
		t.Fatal(got)
	}
	c.Close()
	c = NewCenter(Options{FeedbackDir: dir})
	defer c.Close()
	if len(c.Samples()) != 1 {
		t.Fatal("committed result not recovered")
	}
}

func TestFeedbackRejectsUnexportableInputBeforeArchive(t *testing.T) {
	dir := t.TempDir()
	c := NewCenter(Options{FeedbackDir: dir})
	defer c.Close()
	req := testCtx()
	req.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	req.RawBody = []byte("q=" + strings.Repeat("a", 40000))
	if _, err := c.AddSample(req, "malicious", "CMD", "exercise", "test"); err == nil {
		t.Fatal("unexportable concatenated input archived")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 || len(c.Samples()) != 0 {
		t.Fatal("oversize rejection had side effects")
	}
}

func TestPersistentFeedbackIndexSurvivesMemoryPressure(t *testing.T) {
	c := NewCenter(Options{FeedbackDir: t.TempDir(), SampleCapacity: 2})
	defer c.Close()
	req := testCtx()
	if _, err := c.AddSample(req, "benign", "", "analyst", "train"); err != nil {
		t.Fatal(err)
	}
	c.ShrinkEvidenceCaches()
	if _, err := c.AddSample(req, "malicious", "SQLI", "exercise", "test"); err == nil {
		t.Fatal("memory pressure lost partition identity")
	}
	if c.FeedbackStatus()["capacity"] != 2 {
		t.Fatal("persistent index capacity changed")
	}
}

func TestFeedbackRejectsTruncatedCaptureWithoutAllow(t *testing.T) {
	c := NewCenter(Options{FeedbackDir: t.TempDir()})
	defer c.Close()
	req := testCtx()
	req.BodyTruncated = true
	p := testPolicy()
	r := result(ModuleSemanticEngine, .95, RiskHigh)
	c.DetectWithPolicy(context.Background(), req, p, []Result{r})
	if _, err := c.MarkFalsePositive(c.Alerts()[0].ID); err == nil {
		t.Fatal("truncated capture granted exact allow")
	}
	if _, err := c.AddSample(req, "malicious", "SQLI", "exercise", "test"); err == nil {
		t.Fatal("truncated manual sample accepted")
	}
	if len(c.Samples()) != 0 {
		t.Fatal("truncated sample archived")
	}
}
