package rules

// normalizeURLPath uses byte-oriented URL segments, independent of the host OS.
// It does not decode escapes, resolve drive letters or consult the filesystem.
func normalizeURLPath(value string, windows bool) string {
	if value == "" {
		return value
	}
	separator := func(c byte) bool { return c == '/' || windows && c == '\\' }
	absolute := separator(value[0])
	trailing := separator(value[len(value)-1])
	out := make([]byte, 0, len(value))
	if absolute {
		out = append(out, '/')
	}
	base := len(out)
	segments, parents := 0, 0
	for pos := 0; pos < len(value); {
		if separator(value[pos]) {
			pos++
			continue
		}
		start := pos
		for pos < len(value) && !separator(value[pos]) {
			pos++
		}
		segment := value[start:pos]
		if segment == "." {
			continue
		}
		if segment == ".." {
			if segments > parents {
				// Each scanned byte is removed, so all pops together are O(n).
				end := len(out)
				for end > base && out[end-1] != '/' {
					end--
				}
				if end > base {
					end--
				}
				out = out[:end]
				segments--
				continue
			}
			if absolute {
				continue
			}
			parents++
		}
		if segments > 0 {
			out = append(out, '/')
		}
		out = append(out, segment...)
		segments++
	}
	if trailing && segments > 0 {
		out = append(out, '/')
	}
	return string(out)
}
