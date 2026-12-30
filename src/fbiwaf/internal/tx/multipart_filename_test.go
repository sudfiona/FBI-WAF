package tx

import (
	"bytes"
	"io"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestMultipartPreservesClientFilename(t *testing.T) {
	for _, tc := range []struct {
		name, disposition, want string
	}{
		{"relative path", `form-data; name="upload"; filename="../report.txt"`, "../report.txt"},
		{"absolute path", `form-data; name="upload"; filename="/var/tmp/report.txt"`, "/var/tmp/report.txt"},
		{"Windows path", `form-data; name="upload"; filename="..\report.txt"`, `..\report.txt`},
		{"quoted backslash", `form-data; name="upload"; filename="..\\report.txt"`, `..\report.txt`},
		{"mixed separators", `form-data; name="upload"; filename="a\../report.txt"`, `a\../report.txt`},
		{"percent remains encoded", `form-data; name="upload"; filename="%2e%2e%2freport.txt"`, "%2e%2e%2freport.txt"},
		{"UTF8 extended", `form-data; name="upload"; filename*=UTF-8''..%2F%E6%8A%A5%E5%91%8A.txt`, "../报告.txt"},
		{"extended overrides fallback", `form-data; name="upload"; filename="safe.txt"; filename*=UTF-8''..%2Freport.txt`, "../report.txt"},
		{"continuations do not override filename", `form-data; name=upload; filename="../real/report.txt"; filename*0="../fake/report.txt"`, "../real/report.txt"},
		{"unknown duplicates ignored", `form-data; name=upload; filename="../report.txt"; x=a; x=b`, "../report.txt"},
		{"name continuation ignored", `form-data; name=upload; name*0=other; filename="../report.txt"`, "../report.txt"},
		{"quoted semicolon and quote", `form-data; name=upload; filename="a;filename*0=bad;\"final.txt"`, `a;filename*0=bad;"final.txt`},
		{"extended decodes once", `form-data; name=upload; filename*=UTF-8''%252e%252e%252freport.txt`, "%2e%2e%2freport.txt"},
		{"case insensitive parameters", `FORM-DATA; NAME=upload; FILENAME="../report.txt"`, "../report.txt"},
		{"invalid extended uses fallback", `form-data; name=upload; filename="../fallback.txt"; filename*=UTF-8''bad%zz`, "../fallback.txt"},
		{"Unicode normal", `form-data; name="upload"; filename="报告.png"`, "报告.png"},
		{"quoted name", `form-data; name="upload"; filename="report \"final\".pdf"`, `report "final".pdf`},
		{"dots stay literal", `form-data; name="upload"; filename=".."`, ".."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte("--filename-boundary\r\nContent-Disposition: " + tc.disposition + "\r\nContent-Type: application/octet-stream\r\n\r\nfixture-content\r\n--filename-boundary--\r\n")
			request := httptest.NewRequest("POST", "http://upload.test/upload", bytes.NewReader(body))
			request.Header.Set("Content-Type", "multipart/form-data; boundary=filename-boundary")
			transaction := New()
			if err := transaction.Populate(request, "upload", "", nil, len(body)); err != nil {
				t.Fatal(err)
			}
			defer request.Body.Close()
			if got := transaction.Files["upload"]; !reflect.DeepEqual(got, []string{tc.want}) {
				t.Errorf("client filename=%q want=%q", got, tc.want)
			}
			if got := transaction.Args.Get("upload"); !reflect.DeepEqual(got, []string{tc.want}) {
				t.Errorf("multipart argument=%q want=%q", got, tc.want)
			}
			replayed, err := io.ReadAll(request.Body)
			if err != nil || !bytes.Equal(replayed, body) || !bytes.Equal(transaction.Body, body) || transaction.BodyCut {
				t.Fatal("filename extraction changed original upload bytes or completeness")
			}
		})
	}
}

func TestMultipartFilenameFieldsAndDuplicates(t *testing.T) {
	body := []byte("--file-fields\r\nContent-Disposition: form-data; name=upload; filename=\"../first.txt\"\r\n\r\na\r\n--file-fields\r\nContent-Disposition: form-data; name=upload; filename=\"../second.txt\"\r\n\r\nb\r\n--file-fields\r\nContent-Disposition: form-data; name=note\r\n\r\n../ordinary-field.txt\r\n--file-fields\r\nContent-Disposition: form-data; name=empty; filename=\"\"\r\n\r\nempty-file-body\r\n--file-fields--\r\n")
	request := httptest.NewRequest("POST", "http://upload.test/", bytes.NewReader(body))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=file-fields")
	transaction := New()
	if err := transaction.Populate(request, "upload", "", nil, len(body)); err != nil {
		t.Fatal(err)
	}
	defer request.Body.Close()
	if len(transaction.Files) != 1 || !reflect.DeepEqual(transaction.Files["upload"], []string{"../first.txt", "../second.txt"}) {
		t.Fatalf("file fields or duplicates lost: %+v", transaction.Files)
	}
	if !reflect.DeepEqual(transaction.Args.Get("note"), []string{"../ordinary-field.txt"}) || !reflect.DeepEqual(transaction.Args.Get("empty"), []string{"empty-file-body"}) {
		t.Fatal("ordinary or empty-filename field behavior changed")
	}
}

func TestMultipartFilenameDoesNotExpandAcceptedSyntax(t *testing.T) {
	for _, disposition := range []string{
		`form-data; name="upload"; filename=../unquoted.txt`,
		`form-data; name="upload"; filename="first.txt"; filename="second.txt"`,
		`form-data; name="upload"; filename*0*=UTF-8''..%2F; filename*1*=report.txt`,
		`form-data; name="upload"; filename*=UTF-8''bad%zz`,
	} {
		t.Run(disposition, func(t *testing.T) {
			body := []byte("--invalid-filename\r\nContent-Disposition: " + disposition + "\r\n\r\nfixture-content\r\n--invalid-filename--\r\n")
			request := httptest.NewRequest("POST", "http://upload.test/", bytes.NewReader(body))
			request.Header.Set("Content-Type", "multipart/form-data; boundary=invalid-filename")
			transaction := New()
			if err := transaction.Populate(request, "upload", "", nil, len(body)); err != nil {
				t.Fatal(err)
			}
			defer request.Body.Close()
			if len(transaction.Files) != 0 {
				t.Fatalf("unsupported filename syntax became a file: %+v", transaction.Files)
			}
		})
	}
}
