package update

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenNativeAndFileURLSources(t *testing.T) {
	local := filepath.Join(t.TempDir(), "feed with spaces #1.json")
	const content = "local feed contents"
	if err := os.WriteFile(local, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	urlPath := filepath.ToSlash(local)
	if runtime.GOOS == "windows" {
		urlPath = "/" + urlPath
	}
	fileURL := &url.URL{Scheme: "file", Path: urlPath}
	localhostURL := *fileURL
	localhostURL.Host = "localhost"
	for _, src := range []string{local, fileURL.String(), localhostURL.String()} {
		t.Run(src, func(t *testing.T) {
			r, err := openSource(context.Background(), http.DefaultClient, src)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			body, err := io.ReadAll(r)
			if err != nil || string(body) != content {
				t.Fatalf("read %q: body=%q err=%v", src, body, err)
			}
		})
	}
}

func TestResolveSourcesIndependentOfHostOS(t *testing.T) {
	for _, tc := range []struct{ base, ref, want string }{
		{`C:\feed\manifest.json`, "files/a.conf", `C:\feed\files\a.conf`},
		{"C:/feed/manifest.json", "files/a.conf", "C:/feed/files/a.conf"},
		{`\\server\share\manifest.json`, "files/a.conf", `\\server\share\files\a.conf`},
		{"/opt/feed/manifest.json", "files/a.conf", "/opt/feed/files/a.conf"},
		{"https://feed.example/m.json", `C:\feed\a.conf`, `C:\feed\a.conf`},
		{"file:///C:/feed/manifest.json", "files/a%20b.conf", "file:///C:/feed/files/a%20b.conf"},
		{"file://localhost/opt/feed/m.json", "files/a.conf", "file://localhost/opt/feed/files/a.conf"},
	} {
		if got, err := resolveRef(tc.base, tc.ref); err != nil || got != tc.want {
			t.Errorf("resolveRef(%q, %q)=%q, %v; want %q", tc.base, tc.ref, got, err, tc.want)
		}
	}
	for _, ref := range []string{"ftp://feed/a.conf", `..\escape.conf`} {
		if _, err := resolveRef("C:/feed/manifest.json", ref); err == nil {
			t.Errorf("unsafe ref accepted: %q", ref)
		}
	}
}

func TestOpenSourceRejectsUnsupportedProtocolsAndUntrustedTLS(t *testing.T) {
	for _, src := range []string{"ftp://feed/a", "C:relative.json", "file:///tmp/a?query=1", "file:///tmp/a#fragment"} {
		if r, err := openSource(context.Background(), http.DefaultClient, src); err == nil {
			r.Close()
			t.Errorf("unsupported source accepted: %q", src)
		}
	}
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("feed"))
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	if r, err := openSource(context.Background(), client, server.URL); err == nil {
		r.Close()
		t.Fatal("untrusted HTTPS certificate was accepted")
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected certificate rejection, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("untrusted TLS reached HTTP handler")
	}
	// The exact same URL works when the caller explicitly trusts its CA.
	r, err := openSource(context.Background(), server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
}
