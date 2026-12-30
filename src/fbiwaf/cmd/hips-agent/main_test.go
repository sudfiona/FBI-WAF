package main

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestMissingCredentialsFailClosed(t *testing.T) {
	for _, args := range [][]string{{}, {"--site", "s", "--probe", "p", "--watch-path", "/srv/www"}, {"--site", "s", "--probe", "p", "--endpoint", "http://localhost", "--watch-path", "/srv/www"}, {"--site", "s", "--probe", "p", "--dry-run"}} {
		if e := run(context.Background(), args, io.Discard); e == nil {
			t.Fatal("invalid command accepted", args)
		}
	}
}

func TestWebRootPIDFlagValidation(t *testing.T) {
	for _, value := range []string{"0", "1", "-1", "all", "2,3"} {
		args := []string{"--site", "s", "--probe", "p", "--dry-run", "--web-root-pid", value}
		if err := run(context.Background(), args, io.Discard); err == nil || !strings.Contains(err.Error(), "greater than 1") {
			t.Fatal(value, err)
		}
	}
	var roots rootPIDs
	if err := roots.Set("123"); err != nil {
		t.Fatal(err)
	}
	if err := roots.Set("456"); err != nil || len(roots) != 2 {
		t.Fatal(roots, err)
	}
}
