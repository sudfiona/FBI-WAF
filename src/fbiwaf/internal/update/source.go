package update

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"fbiwaf/internal/subscribe"
)

func openLocalSource(local string) (io.ReadCloser, error) {
	f, err := os.Open(local)
	if err != nil {
		return nil, permanent(fmt.Errorf("打开 %s: %w", local, err))
	}
	return f, nil
}

func localFileURLPath(u *url.URL) (string, error) {
	if u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || !subscribe.IsAbsoluteSourcePath(u.Path) {
		return "", fmt.Errorf("file URL 必须包含绝对路径且不能包含用户、查询或片段")
	}
	local := u.Path
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		if runtime.GOOS != "windows" {
			return "", fmt.Errorf("file URL 主机 %q 不是本机", u.Host)
		}
		return filepath.FromSlash("//" + u.Host + local), nil
	}
	// RFC 8089 drive form: file:///C:/feed/manifest.json.
	if runtime.GOOS == "windows" && len(local) >= 4 && local[0] == '/' && local[2] == ':' && local[3] == '/' {
		local = local[1:]
	}
	return filepath.FromSlash(local), nil
}

func resolveLocalRef(base, ref string) string {
	// POSIX paths stay POSIX even on Windows. Windows paths preserve their
	// spelling while slash-based path operations remain independent of GOOS.
	backslashes := strings.Contains(base, `\`)
	normalized := strings.ReplaceAll(base, `\`, "/")
	resolved := path.Join(path.Dir(normalized), strings.ReplaceAll(ref, `\`, "/"))
	if strings.HasPrefix(normalized, "//") {
		resolved = "/" + resolved
	}
	if backslashes {
		return strings.ReplaceAll(resolved, "/", `\`)
	}
	return resolved
}
