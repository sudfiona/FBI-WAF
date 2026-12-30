package subscribe

import "strings"

// IsAbsoluteSourcePath recognizes local path syntax independently of the host
// OS. Feed manifests may carry either POSIX paths or Windows drive/UNC paths;
// drive letters must be classified before net/url treats them as URI schemes.
func IsAbsoluteSourcePath(src string) bool {
	if strings.ContainsRune(src, '\x00') || strings.Contains(src, "://") {
		return false
	}
	if strings.HasPrefix(src, "/") {
		return true
	}
	if len(src) >= 3 && ((src[0] >= 'a' && src[0] <= 'z') || (src[0] >= 'A' && src[0] <= 'Z')) && src[1] == ':' && (src[2] == '\\' || src[2] == '/') {
		return true
	}
	if strings.HasPrefix(src, `\\`) {
		parts := strings.Split(strings.TrimPrefix(src, `\\`), `\`)
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	}
	return false
}
