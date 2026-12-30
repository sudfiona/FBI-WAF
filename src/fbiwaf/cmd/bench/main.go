// Command bench is a tiny keep-alive HTTP load generator used to measure
// FBI-WAF throughput and latency against a raw backend.
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8080/", "target URL")
	conc := flag.Int("c", 50, "concurrency")
	dur := flag.Duration("d", 10*time.Second, "duration")
	method := flag.String("X", "GET", "HTTP method")
	body := flag.String("d-body", "", "request body")
	ctype := flag.String("ctype", "", "Content-Type")
	ua := flag.String("ua", "fbiwaf-bench/1.0", "User-Agent")
	host := flag.String("host", "", "override Host header")
	flag.Parse()

	tr := &http.Transport{
		MaxIdleConns:        *conc * 4,
		MaxIdleConnsPerHost: *conc * 4,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	var ok, failed, blocked int64
	lat := make([]int64, 0, 1<<16)
	var mu sync.Mutex

	deadline := time.Now().Add(*dur)
	var wg sync.WaitGroup
	for i := 0; i < *conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]int64, 0, 1024)
			for time.Now().Before(deadline) {
				var rd io.Reader
				if *body != "" {
					rd = strings.NewReader(*body)
				}
				req, err := http.NewRequest(*method, *url, rd)
				if err != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				if *ctype != "" {
					req.Header.Set("Content-Type", *ctype)
				}
				req.Header.Set("User-Agent", *ua)
				if *host != "" {
					req.Host = *host
				}
				t0 := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				d := time.Since(t0).Microseconds()
				local = append(local, d)
				switch {
				case resp.StatusCode >= 200 && resp.StatusCode < 400:
					atomic.AddInt64(&ok, 1)
				default:
					atomic.AddInt64(&blocked, 1)
				}
			}
			mu.Lock()
			lat = append(lat, local...)
			mu.Unlock()
		}()
	}
	wg.Wait()

	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) int64 {
		if len(lat) == 0 {
			return 0
		}
		i := int(float64(len(lat)-1) * p)
		return lat[i]
	}
	secs := dur.Seconds()
	fmt.Printf("url=%s c=%d dur=%.0fs ok=%d blocked=%d err=%d rps=%.1f\n",
		*url, *conc, secs, ok, blocked, failed, float64(ok+blocked)/secs)
	fmt.Printf("latency_us  mean=%.0f p50=%.0f p90=%.0f p95=%.0f p99=%.0f max=%.0f\n",
		mean(lat), float64(pct(0.50)), float64(pct(0.90)), float64(pct(0.95)), float64(pct(0.99)), float64(pct(1.0)))
}

func mean(v []int64) float64 {
	if len(v) == 0 {
		return 0
	}
	var s int64
	for _, x := range v {
		s += x
	}
	return float64(s) / float64(len(v))
}
