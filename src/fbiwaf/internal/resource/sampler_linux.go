package resource

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func hostCounters() (uint64, uint64, float64, string, error) {
	const source = "linux:/proc/stat+/proc/meminfo"
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, 0, source, err
	}
	f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, 0, source, fmt.Errorf("invalid /proc/stat CPU counters")
	}
	var total, idle uint64
	// guest counters already belong to user/nice; do not double count.
	for i := 1; i < len(f) && i <= 8; i++ {
		v, e := strconv.ParseUint(f[i], 10, 64)
		if e != nil {
			return 0, 0, 0, source, e
		}
		total += v
		if i == 4 || i == 5 {
			idle += v
		}
	}
	mem, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, source, err
	}
	defer mem.Close()
	var size, available uint64
	scanner := bufio.NewScanner(mem)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			size = v
		case "MemAvailable:":
			available = v
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, 0, source, err
	}
	if size == 0 || available > size {
		return 0, 0, 0, source, fmt.Errorf("invalid /proc/meminfo memory counters")
	}
	return total, idle, 100 * float64(size-available) / float64(size), source, nil
}
