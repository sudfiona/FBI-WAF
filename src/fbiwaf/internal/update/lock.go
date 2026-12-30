package update

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// acquireFileLock takes the cross-process lock by creating the lock directory.
// os.Mkdir is atomic on every filesystem we care about, so exactly one process
// wins. A lock older than stale is assumed to belong to a crashed run and is
// taken over once.
//
// The returned function releases the lock and is safe to call more than once.
func acquireFileLock(root string, stale time.Duration) (func(), error) {
	dir := lockDir(root)
	acquired := make(chan struct{}, 1)

	take := func() error {
		err := os.Mkdir(dir, 0o755)
		if err == nil {
			// Record who holds it; useful when a human has to clean up.
			_ = os.WriteFile(dirSep(dir, "owner"), []byte(fmt.Sprintf("pid=%d at=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))), 0o644)
			acquired <- struct{}{}
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("创建锁 %s: %w", dir, err)
		}
		info, statErr := os.Stat(dir)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				// Raced with the previous holder's release; retry once.
				if err := os.Mkdir(dir, 0o755); err == nil {
					acquired <- struct{}{}
					return nil
				}
			}
			return ErrBusy
		}
		if stale > 0 && time.Since(info.ModTime()) > stale {
			// Crashed holder: clear and try once more.
			if err := os.RemoveAll(dir); err != nil {
				return fmt.Errorf("清理过期锁 %s: %w", dir, err)
			}
			if err := os.Mkdir(dir, 0o755); err != nil {
				return ErrBusy
			}
			acquired <- struct{}{}
			return nil
		}
		return ErrBusy
	}

	if err := take(); err != nil {
		return nil, err
	}

	released := false
	return func() {
		if released {
			return
		}
		released = true
		<-acquired
		_ = os.RemoveAll(dir)
	}, nil
}

func dirSep(dir, name string) string {
	if dir == "" {
		return name
	}
	if dir[len(dir)-1] == '/' || dir[len(dir)-1] == '\\' {
		return dir + name
	}
	return dir + string(os.PathSeparator) + name
}
