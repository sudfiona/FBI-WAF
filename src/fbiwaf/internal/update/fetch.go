package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fbiwaf/internal/subscribe"
)

// maxManifestBytes bounds how much we read for a manifest. A manifest is a few
// hundred KiB at most; anything larger is either a mistake or an attack.
const maxManifestBytes = 8 << 20

// permanentError marks an error that retrying cannot fix (bad manifest,
// checksum mismatch, unsupported scheme...). withRetry returns it immediately.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

func permanent(err error) error {
	if err == nil {
		return nil
	}
	var pe *permanentError
	if errors.As(err, &pe) {
		return err
	}
	return &permanentError{err: err}
}

func isPermanent(err error) bool {
	var pe *permanentError
	return errors.As(err, &pe)
}

// withRetry runs fn up to retries times with exponential backoff
// (backoff, 2*backoff, 4*backoff ...). It returns the number of attempts made
// so the caller can log or assert on it.
func withRetry(ctx context.Context, retries int, backoff time.Duration, fn func(context.Context) error) (int, error) {
	if retries < 1 {
		retries = 1
	}
	var lastErr error
	for attempt := 1; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return attempt - 1, err
		}
		err := fn(ctx)
		if err == nil {
			return attempt, nil
		}
		lastErr = err
		if isPermanent(err) {
			return attempt, err
		}
		if attempt == retries {
			break
		}
		delay := backoff
		for i := 1; i < attempt; i++ {
			delay *= 2
		}
		select {
		case <-ctx.Done():
			return attempt, ctx.Err()
		case <-time.After(delay):
		}
	}
	return retries, lastErr
}

// openSource opens an item or manifest source: http(s), file://, or an
// absolute local path.
func openSource(ctx context.Context, client *http.Client, src string) (io.ReadCloser, error) {
	if subscribe.IsAbsoluteSourcePath(src) {
		return openLocalSource(src)
	}
	u, err := url.Parse(src)
	if err != nil {
		return nil, permanent(fmt.Errorf("解析地址 %q: %w", src, err))
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return nil, permanent(err)
		}
		req.Header.Set("User-Agent", "fbiwaf-updater/1.0")
		req.Header.Set("Accept", "application/json, text/plain, */*")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("请求 %s: %w", src, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			err := fmt.Errorf("%s 返回 HTTP %d", src, resp.StatusCode)
			// 4xx is a client-side problem with the feed, not a transient one.
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				return nil, permanent(err)
			}
			return nil, err
		}
		return resp.Body, nil
	case "file":
		local, err := localFileURLPath(u)
		if err != nil {
			return nil, permanent(err)
		}
		return openLocalSource(local)
	case "":
		return nil, permanent(fmt.Errorf("%q 既不是 http(s)/file URL，也不是绝对路径", src))
	default:
		return nil, permanent(fmt.Errorf("协议 %q 不受支持", u.Scheme))
	}
}

// readManifestFrom downloads, validates and (when the channel carries a public
// key) verifies the manifest at src. The returned raw bytes are the exact bytes
// that were verified, which the snapshot keeps for auditability.
func (u *Updater) readManifestFrom(ctx context.Context, src string, pub ed25519.PublicKey) (*subscribe.Manifest, []byte, int, error) {
	var (
		raw []byte
		m   *subscribe.Manifest
	)
	attempts, err := withRetry(ctx, u.opts.Retries, u.opts.Backoff, func(ctx context.Context) error {
		rc, err := openSource(ctx, u.opts.Client, src)
		if err != nil {
			return err
		}
		defer rc.Close()
		body, err := io.ReadAll(io.LimitReader(rc, maxManifestBytes+1))
		if err != nil {
			return fmt.Errorf("读取清单: %w", err)
		}
		if len(body) > maxManifestBytes {
			return permanent(fmt.Errorf("清单超过 %d 字节上限", maxManifestBytes))
		}
		parsed, err := subscribe.ParseManifest(body)
		if err != nil {
			return permanent(err)
		}
		if pub != nil {
			if verr := subscribe.VerifyManifest(body, pub); verr != nil {
				return permanent(fmt.Errorf("清单验签失败: %w", verr))
			}
			u.logf("清单签名校验通过（%s version=%s）", src, parsed.Version)
		} else {
			u.logf("未配置公钥，跳过验签（%s version=%s）", src, parsed.Version)
		}
		raw, m = body, parsed
		return nil
	})
	if err != nil {
		return nil, nil, attempts, err
	}
	return m, raw, attempts, nil
}

// fetchToFile streams src into dest while hashing it, then enforces both the
// expected byte count and the expected digest. The file is removed on any
// mismatch so a failed item never looks staged.
func (u *Updater) fetchToFile(ctx context.Context, src, dest string, want int64, wantSHA string) (int64, error) {
	rc, err := openSource(ctx, u.opts.Client, src)
	if err != nil {
		return 0, err
	}
	defer rc.Close()

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return 0, permanent(fmt.Errorf("创建目录: %w", err))
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, permanent(fmt.Errorf("创建 %s: %w", dest, err))
	}

	h := sha256.New()
	// Read one byte past the expected size so an oversized payload is caught
	// without buffering it.
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(rc, want+1))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(dest)
		return n, fmt.Errorf("下载 %s: %w", src, copyErr)
	}
	if syncErr != nil {
		_ = os.Remove(dest)
		return n, fmt.Errorf("fsync %s: %w", dest, syncErr)
	}
	if closeErr != nil {
		_ = os.Remove(dest)
		return n, fmt.Errorf("关闭 %s: %w", dest, closeErr)
	}

	if n != want {
		_ = os.Remove(dest)
		return n, permanent(fmt.Errorf("%s 大小不符：清单声明 %d 字节，实际 %d 字节", src, want, n))
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		_ = os.Remove(dest)
		return n, permanent(fmt.Errorf("%s 摘要不符：清单声明 %s，实际 %s", src, wantSHA, got))
	}
	return n, nil
}

// resolveRef resolves an item url that may be relative against the manifest
// location, as the contract requires.
func resolveRef(base, ref string) (string, error) {
	if strings.TrimSpace(ref) == "" {
		return "", errors.New("item url 为空")
	}
	if err := subscribe.ValidateRef(ref); err != nil {
		return "", err
	}
	if subscribe.IsAbsoluteSourcePath(ref) {
		return ref, nil
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("解析 item url %q: %w", ref, err)
	}
	if ru.Scheme != "" {
		return ref, nil
	}
	if subscribe.IsAbsoluteSourcePath(base) {
		return resolveLocalRef(base, ru.Path), nil
	}
	bu, err := url.Parse(base)
	if err == nil {
		switch strings.ToLower(bu.Scheme) {
		case "http", "https":
			return bu.ResolveReference(ru).String(), nil
		case "file":
			return bu.ResolveReference(ru).String(), nil
		}
	}
	return "", fmt.Errorf("清单地址 %q 不是受支持的 URL 或绝对路径", base)
}
