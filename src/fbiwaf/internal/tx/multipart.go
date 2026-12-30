package tx

import (
	"mime"
	"mime/multipart"
	"strings"
)

// inspectionFilename retains path components for detection, never for storing
// files. Part.FileName applies the host-dependent filepath.Base, which removes
// precisely the traversal evidence upload rules need to inspect.
func inspectionFilename(part *multipart.Part) string {
	filename := part.FileName()
	if filename == "" {
		// Keep net/http's recognition and invalid/empty filename behavior. In
		// particular, do not turn unsupported RFC 2231 continuations into files.
		return ""
	}
	// Go's multipart parser accepts filename/filename* but ignores filename*0*,
	// while mime.ParseMediaType assembles continuations. Select just the two
	// recognized parameters; let mime do all unquoting and extended decoding.
	value := part.Header.Get("Content-Disposition")
	var selected strings.Builder
	selected.WriteString("form-data")
	start, quoted := 0, false
	for i := 0; i <= len(value); i++ {
		if i < len(value) {
			if quoted && value[i] == '\\' && i+1 < len(value) {
				i++
				continue
			}
			if value[i] == '"' {
				quoted = !quoted
			}
		}
		if i != len(value) && (value[i] != ';' || quoted) {
			continue
		}
		segment := value[start:i]
		key, _, ok := strings.Cut(segment, "=")
		key = strings.TrimSpace(key)
		if ok && (strings.EqualFold(key, "filename") || strings.EqualFold(key, "filename*")) {
			selected.WriteByte(';')
			selected.WriteString(segment)
		}
		start = i + 1
	}
	if _, params, err := mime.ParseMediaType(selected.String()); err == nil && params["filename"] != "" {
		return params["filename"]
	}
	// Preserve the existing recognized value if the public MIME parser cannot
	// recover it. No raw-header guessing or additional percent decoding.
	return filename
}
