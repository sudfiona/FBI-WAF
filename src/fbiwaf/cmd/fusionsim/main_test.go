package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandStrictInputAndReport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cases.json")
	fixture := `{"version":"test-only","provenance":"unit fixture","synthetic":true,"cases":[{"id":"clean","context":{"trace_id":"t"},"results":[],"expected":"ALLOW"}]}`
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"-data", path}, &out); err != nil || !strings.Contains(out.String(), `"candidate_mismatches": 0`) {
		t.Fatalf("command failed: %v %s", err, out.String())
	}
	if err := os.WriteFile(path, []byte(strings.Replace(fixture, `"version"`, `"unknown"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-data", path}, &bytes.Buffer{}); err == nil {
		t.Fatal("unknown input field accepted")
	}
}
