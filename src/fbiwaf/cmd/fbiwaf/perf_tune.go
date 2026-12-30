package main

import (
	"bufio"
	"log"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

// detectTotalMemoryMB reads host physical memory (MiB) from /proc/meminfo on Linux.
// Returns 0 when unavailable (e.g. non-Linux dev environments).
func detectTotalMemoryMB() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil && kb > 0 {
					return kb / 1024
				}
			}
			break
		}
	}
	return 0
}

// computeMemoryLimitMB computes an aggressive yet OOM-safe soft memory limit
// to maximize utilization of server RAM while leaving OS/kernel headroom.
func computeMemoryLimitMB(totalMB int64) (limitMB int64, gogc int) {
	switch {
	case totalMB >= 4096:
		return totalMB * 85 / 100, 200
	case totalMB >= 2048:
		return totalMB * 80 / 100, 150
	case totalMB >= 1024:
		return totalMB * 75 / 100, 125
	case totalMB >= 256:
		return totalMB * 65 / 100, 100
	default:
		return 0, 100
	}
}

// tuneRuntimeForHost configures GOMAXPROCS, GOMEMLIMIT, and GOGC to utilize
// all available server CPU cores and RAM unless explicitly overridden by env.
func tuneRuntimeForHost() {
	cpus := runtime.NumCPU()
	if os.Getenv("GOMAXPROCS") == "" && cpus > 0 {
		runtime.GOMAXPROCS(cpus)
	}
	totalMB := detectTotalMemoryMB()
	limitMB, gogc := computeMemoryLimitMB(totalMB)

	appliedLimitMB := int64(0)
	if os.Getenv("GOMEMLIMIT") == "" && limitMB > 0 {
		debug.SetMemoryLimit(limitMB * 1024 * 1024)
		appliedLimitMB = limitMB
	}
	appliedGOGC := gogc
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(gogc)
	}
	fdCur, fdMax := raiseFileDescriptorLimit()
	if fdCur > 0 {
		log.Printf("[perf] cpu=%d gomaxprocs=%d total_mem=%dMB mem_limit=%dMB gogc=%d nofile=%d/%d",
			cpus, runtime.GOMAXPROCS(0), totalMB, appliedLimitMB, appliedGOGC, fdCur, fdMax)
	} else {
		log.Printf("[perf] cpu=%d gomaxprocs=%d total_mem=%dMB mem_limit=%dMB gogc=%d",
			cpus, runtime.GOMAXPROCS(0), totalMB, appliedLimitMB, appliedGOGC)
	}
}
