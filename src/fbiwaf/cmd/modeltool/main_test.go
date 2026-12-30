package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIPipelineAndReleaseRefusal(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "synthetic.json")
	model := filepath.Join(dir, "candidate.json")
	fixture := `{"version":"synthetic-cli-v1","provenance":"synthetic unit fixture","license":"test-only","synthetic":true,"samples":[{"input":"hello flowers","label":"benign","split":"train","group":"b1","source":"synthetic"},{"input":"union select secret","label":"malicious","split":"train","group":"a1","source":"synthetic"},{"input":"hello roses","label":"benign","split":"eval","group":"b2","source":"synthetic"},{"input":"union select token","label":"malicious","split":"eval","group":"a2","source":"synthetic"},{"input":"union select credentials","label":"malicious","split":"regression","group":"a3","source":"synthetic"}]}`
	if e := os.WriteFile(data, []byte(fixture), 0600); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if e := run(ctx, []string{"train", "-data", data, "-out", model, "-version", "test-cli", "-epochs", "3"}); e != nil {
		t.Fatal(e)
	}
	if e := run(ctx, []string{"eval", "-data", data, "-model", model}); e != nil {
		t.Fatal(e)
	}
	if e := run(ctx, []string{"release", "-data", data, "-model", model}); e == nil {
		t.Fatal("release accepted missing signing key/output")
	}
	if e := run(ctx, []string{"train", "-data", data, "-out", model, "-version", "test-cli"}); e == nil {
		t.Fatal("overwrote model")
	}
}
