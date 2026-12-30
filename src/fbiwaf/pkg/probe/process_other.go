//go:build !linux

package probe

import (
	"context"
	"errors"
)

func processSnapshot(context.Context) (map[string]processState, error) {
	return nil, errors.New("probe: process monitor requires Linux /proc")
}
