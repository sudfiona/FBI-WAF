// Command echo is a minimal, allocation-light HTTP backend used as the
// upstream for throughput benchmarks (python http.server is too slow).
package main

import (
	"flag"
	"io"
	"net/http"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9001", "listen address")
	flag.Parse()

	mux := http.NewServeMux()
	h := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Server", "echo-fast/1.0")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
	mux.HandleFunc("/", h)

	srv := &http.Server{Addr: *addr, Handler: mux}
	_ = srv.ListenAndServe()
}
