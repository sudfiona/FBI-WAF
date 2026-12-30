//go:build !linux && !windows

package resource

import "fmt"

func hostCounters() (uint64, uint64, float64, string, error) {
	return 0, 0, 0, "unsupported", fmt.Errorf("host resource counters unavailable on this platform")
}
