package tx

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type countedBody struct {
	io.Reader
	read, closed int
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
func (b *countedBody) Close() error { b.closed++; return nil }

func TestPopulateInspectionWindowPreservesBody(t *testing.T) {
	const limit = 1 << 20
	for _, size := range []int{0, 32, limit, limit + 1, 2*limit + 123} {
		for _, length := range []int64{int64(size), -1} {
			payload := bytes.Repeat([]byte("a"), size)
			original := &countedBody{Reader: bytes.NewReader(payload)}
			req := httptest.NewRequest("POST", "http://test.local/", nil)
			req.Body, req.ContentLength = original, length
			tr := New()
			if err := tr.Populate(req, "test", "", nil, limit); err != nil {
				t.Fatal(err)
			}
			wantRead := min(size, limit+1)
			if original.read != wantRead || original.closed != 0 {
				t.Fatalf("size=%d read=%d closed=%d", size, original.read, original.closed)
			}
			if len(tr.Body) != min(size, limit) || tr.BodyCut != (size > limit) || req.ContentLength != length {
				t.Fatalf("size=%d inspected=%d cut=%v contentLength=%d", size, len(tr.Body), tr.BodyCut, req.ContentLength)
			}
			if size > limit && (tr.GetTX("body_cut") != "1" || tr.GetTX("body_limit") != "1048576") {
				t.Fatal("missing inspection limit metadata")
			}
			got, err := io.ReadAll(req.Body)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("size=%d replay length=%d err=%v", size, len(got), err)
			}
			_ = req.Body.Close()
			_ = req.Body.Close()
			if original.closed != 1 {
				t.Fatalf("original closed %d times", original.closed)
			}
		}
	}
}

type failedBody struct{}

func (failedBody) Read([]byte) (int, error) { return 0, errors.New("broken body") }

func TestPopulateReadErrorClosesBody(t *testing.T) {
	original := &countedBody{Reader: failedBody{}}
	req := httptest.NewRequest("POST", "http://test.local/", nil)
	req.Body = original
	if err := New().Populate(req, "test", "", nil, 1024); err == nil {
		t.Fatal("expected read error")
	}
	_ = req.Body.Close()
	if original.closed != 1 {
		t.Fatalf("original closed %d times", original.closed)
	}
}

func TestPopulateDisabledInspectionPreservesStream(t *testing.T) {
	original := &countedBody{Reader: bytes.NewBufferString("payload")}
	req := httptest.NewRequest("POST", "http://test.local/", nil)
	req.Body = original
	if err := New().Populate(req, "test", "", nil, 0); err != nil {
		t.Fatal(err)
	}
	if req.Body != original || original.read != 0 || original.closed != 0 {
		t.Fatal("disabled inspection changed the body")
	}
}

func TestPopulatePreservesNoBody(t *testing.T) {
	req := httptest.NewRequest("GET", "http://test.local/", nil)
	if err := New().Populate(req, "test", "", nil, 1024); err != nil {
		t.Fatal(err)
	}
	if req.Body != http.NoBody || req.ContentLength != 0 {
		t.Fatal("empty request gained a body or changed framing")
	}
}
