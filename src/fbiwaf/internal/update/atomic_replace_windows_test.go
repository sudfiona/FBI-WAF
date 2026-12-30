package update

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func init() {
	openAtomicReplaceReader = openWindowsAtomicReplaceReader
}

func openWindowsAtomicReplaceReader(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// Ordinary os.Open handles do not grant FILE_SHARE_DELETE on Windows. In that
// case replacement must report failure and preserve the old destination, not
// fall back to truncating or removing it. Once the handle closes it must work.
func TestAtomicReplaceWindowsSharing(t *testing.T) {
	for _, method := range []string{"write", "copy"} {
		t.Run(method, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "rules")
			source := filepath.Join(dir, "source")
			const oldBody = "complete old rules"
			const newBody = "complete new rules"
			if err := os.WriteFile(target, []byte(oldBody), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte(newBody), 0o644); err != nil {
				t.Fatal(err)
			}
			replace := func() error {
				if method == "copy" {
					return copyFile(target, source)
				}
				return writeFileAtomic(target, []byte(newBody), 0o644)
			}
			f, err := os.Open(target)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := replace(); !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, syscall.Errno(32)) {
				t.Fatalf("replacement with a non-delete-sharing reader: got %v, want access denied or sharing violation", err)
			}
			if got := readFile(t, target); got != oldBody {
				t.Fatalf("failed replacement changed destination: %q", got)
			}
			if got, err := io.ReadAll(f); err != nil || string(got) != oldBody {
				t.Fatalf("failed replacement changed open handle: %q, %v", got, err)
			}
			leftovers, err := filepath.Glob(filepath.Join(dir, ".rules.tmp-*"))
			if err != nil || len(leftovers) != 0 {
				t.Fatalf("temporary files after failed replacement: %v, %v", leftovers, err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := replace(); err != nil {
				t.Fatalf("replacement after reader closes: %v", err)
			}
			if got := readFile(t, target); got != newBody {
				t.Fatalf("replacement after reader closes: got %q", got)
			}
		})
	}
}
