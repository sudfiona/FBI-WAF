package update

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fbiwaf/internal/subscribe"
)

// Windows overrides this opener in atomic_replace_windows_test.go: readers must
// grant FILE_SHARE_DELETE to allow an open file to be replaced on that platform.
// Other platforms retain os.Open and its existing open-handle guarantees.
var openAtomicReplaceReader = os.Open

// bigRuleBody renders a rule file large enough that an in-place rewrite would
// take measurable time. With a 256 KiB body a truncate-then-write
// implementation leaves a window wide enough for a reader to observe a short
// file, which is exactly what this test refuses to accept.
func bigRuleBody(marker byte, size int) string {
	var b strings.Builder
	b.Grow(size + 160)
	fmt.Fprintf(&b, "SecRule REQUEST_URI \"@contains /%c\" \"id:92%04d,phase:1,deny,status:403\"\n", marker, size)
	for b.Len() < size {
		b.WriteByte(marker)
	}
	b.WriteString("\n")
	return b.String()
}

// bigFeed builds a feed whose rules item is a large body filled with marker, so
// two versions differ in every byte and a torn read cannot be mistaken for a
// complete version.
func bigFeed(t *testing.T, dir, version string, marker byte) string {
	t.Helper()
	return writeFeed(t, dir, version, []feedFile{
		{id: "rules-20-attack", url: "files/rules-20-attack.conf", kind: subscribe.KindRules, body: bigRuleBody(marker, 256<<10)},
		{id: "ip-lists", url: "files/ip-lists.txt", kind: subscribe.KindBlacklist, body: "10.0.0." + string(marker) + "\n"},
	}, "")
}

// newLiveUpdater builds an updater whose live directory is the operator's rule
// directory, the same shape the host program uses.
func newLiveUpdater(t *testing.T, root, live, manifest string) *Updater {
	t.Helper()
	up, err := New(Options{
		Root:     root,
		RulesDir: live,
		Manifest: manifest,
		Retries:  1,
		Backoff:  time.Millisecond,
		Logf:     func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	return up
}

// TestAtomicReplaceNoTornRead is the "atomic replacement is never observed
// half-done" case from resultDefinition item 5. It has two independent halves:
//
//  1. A reader that opened the old version before the swap keeps reading the
//     complete old bytes afterwards. A truncate-then-write implementation would
//     deliver a short or partially overwritten body here, deterministically.
//  2. A reader hammering the path while the updater keeps swapping versions only
//     ever observes one of the complete known bodies — never a prefix, never a
//     mix, never a zero-length file.
func TestAtomicReplaceNoTornRead(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "live")
	feedA := bigFeed(t, filepath.Join(root, "feeda"), "2026.12.14-1", 'A')
	feedB := bigFeed(t, filepath.Join(root, "feedb"), "2026.12.14-2", 'B')
	target := filepath.Join(live, "rules-20-attack")

	mustUpdate(t, newLiveUpdater(t, root, live, feedA))
	bodyA := readFile(t, target)
	if len(bodyA) < 256<<10 {
		t.Fatalf("旧版本内容异常，长度 %d", len(bodyA))
	}

	t.Run("旧句柄在替换后读到完整旧内容", func(t *testing.T) {
		f, err := openAtomicReplaceReader(target)
		if err != nil {
			t.Fatalf("打开旧版本: %v", err)
		}
		defer f.Close()

		// The replace happens while this descriptor is already open.
		mustUpdate(t, newLiveUpdater(t, root, live, feedB))

		got, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("读旧句柄: %v", err)
		}
		if string(got) != bodyA {
			t.Fatalf("旧句柄读到半个文件或被改写：长度 %d，期望 %d", len(got), len(bodyA))
		}
		if now := readFile(t, target); now == bodyA {
			t.Fatal("替换没有生效：路径上仍是旧内容")
		}
	})

	// Back to version A so the concurrency half starts from a known body, and
	// capture both complete bodies to compare against.
	mustUpdate(t, newLiveUpdater(t, root, live, feedA))
	bodyA = readFile(t, target)
	mustUpdate(t, newLiveUpdater(t, root, live, feedB))
	bodyB := readFile(t, target)
	if bodyA == bodyB {
		t.Fatal("两个版本的内容相同，测试无效")
	}

	t.Run("并发读取永不读到半个文件", func(t *testing.T) {
		stop := make(chan struct{})
		bad := make(chan string, 8)
		var reads, seenA, seenB atomic.Int64
		var wg sync.WaitGroup

		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				f, err := openAtomicReplaceReader(target)
				var b []byte
				if err == nil {
					b, err = io.ReadAll(f)
					closeErr := f.Close()
					if err == nil {
						err = closeErr
					}
				}
				if err != nil {
					select {
					case bad <- fmt.Sprintf("读取失败: %v", err):
					default:
					}
					return
				}
				reads.Add(1)
				switch string(b) {
				case bodyA:
					seenA.Add(1)
				case bodyB:
					seenB.Add(1)
				default:
					select {
					case bad <- fmt.Sprintf("读到半个文件或混合内容：长度 %d，期望 %d 或 %d", len(b), len(bodyA), len(bodyB)):
					default:
					}
					return
				}
			}
		}()

		for i := 0; i < 20; i++ {
			if i%2 == 0 {
				mustUpdate(t, newLiveUpdater(t, root, live, feedB))
			} else {
				mustUpdate(t, newLiveUpdater(t, root, live, feedA))
			}
		}
		close(stop)
		wg.Wait()

		select {
		case msg := <-bad:
			t.Fatal(msg)
		default:
		}
		if reads.Load() == 0 {
			t.Fatal("读取方一次都没读到文件，测试无效")
		}
		t.Logf("TORNREAD 证据: 20 次原子替换期间读取 %d 次，读到旧版 %d 次 / 新版 %d 次，无半文件",
			reads.Load(), seenA.Load(), seenB.Load())
	})
}
