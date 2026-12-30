//go:build linux

package probe

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func processSnapshot(ctx context.Context) (map[string]processState, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, errors.New("probe: cannot read /proc")
	}
	current := make(map[string]processState)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		state, err := readProcessState(filepath.Join("/proc", entry.Name()))
		if err == nil {
			current[entry.Name()] = state
		}
	}
	return current, nil
}

func readProcessState(dir string) (processState, error) {
	name, ppid, start, err := readStat(filepath.Join(dir, "stat"))
	if err != nil {
		return processState{}, err
	}
	f, err := os.Open(filepath.Join(dir, "status"))
	if err != nil {
		return processState{}, err
	}
	defer f.Close()
	var uid, euid string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if strings.HasPrefix(s.Text(), "Uid:") {
			fields := strings.Fields(s.Text())
			if len(fields) >= 3 {
				uid, euid = fields[1], fields[2]
			}
			break
		}
	}
	if uid == "" || euid == "" {
		return processState{}, errors.New("probe: process uid unavailable")
	}
	// Reject a process replaced between stat and status, rather than mixing its
	// credentials with the prior process identity.
	name2, ppid2, start2, err := readStat(filepath.Join(dir, "stat"))
	if err != nil || start != start2 || name != name2 || ppid != ppid2 {
		return processState{}, errors.New("probe: process changed during snapshot")
	}
	return processState{name: name, ppid: ppid, uid: uid, euid: euid, startTime: start}, nil
}

func readStat(path string) (string, string, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", err
	}
	s := string(b)
	open, close := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || close <= open {
		return "", "", "", errors.New("probe: invalid process stat")
	}
	rest := strings.Fields(s[close+1:])
	// rest[0] is field 3 (state); starttime is field 22.
	if len(rest) < 20 {
		return "", "", "", errors.New("probe: invalid process stat fields")
	}
	if _, err := strconv.ParseUint(rest[19], 10, 64); err != nil {
		return "", "", "", errors.New("probe: invalid process starttime")
	}
	return s[open+1 : close], rest[1], rest[19], nil
}
