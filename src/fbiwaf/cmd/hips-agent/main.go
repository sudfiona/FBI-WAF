package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"fbiwaf/pkg/probe"
)

type paths []string

func (p *paths) String() string     { return "explicit allowlisted paths" }
func (p *paths) Set(s string) error { *p = append(*p, s); return nil }

type rootPIDs []int

func (p *rootPIDs) String() string { return "explicit Web-service root PIDs" }
func (p *rootPIDs) Set(s string) error {
	pid, err := strconv.Atoi(s)
	if err != nil || pid <= 1 {
		return errors.New("web root PID must be an integer greater than 1")
	}
	if len(*p) >= 64 {
		return errors.New("at most 64 Web root PIDs are allowed")
	}
	*p = append(*p, pid)
	return nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hips-agent", flag.ContinueOnError)
	fs.SetOutput(out)
	var c probe.Config
	var w probe.WatchConfig
	var roots paths
	var webRoots rootPIDs
	var dry, once bool
	var relayAddr, relayTokenFile string
	fs.StringVar(&c.SiteID, "site", "", "site ID (required)")
	fs.StringVar(&c.ProbeID, "probe", "", "probe ID (required)")
	fs.StringVar(&c.Endpoint, "endpoint", "", "HTTPS management origin (required except dry-run)")
	fs.StringVar(&c.GRPCTarget, "grpc-target", "", "optional gRPC mTLS target host:port for event reporting")
	fs.StringVar(&c.CertFile, "cert", "", "mTLS certificate PEM")
	fs.StringVar(&c.KeyFile, "key", "", "mTLS private key PEM")
	fs.StringVar(&c.CAFile, "ca", "", "trusted server CA PEM")
	fs.StringVar(&c.SpoolDir, "spool-dir", "", "private persistent event spool directory")
	fs.StringVar(&relayAddr, "runtime-relay", "", "optional loopback host:port for native runtime events")
	fs.StringVar(&relayTokenFile, "runtime-relay-token-file", "", "file containing at least 32 random bytes")
	fs.Var(&roots, "watch-path", "absolute allowlisted file/directory; repeat (required)")
	fs.Var(&webRoots, "web-root-pid", "Web-service root PID >1; repeat; process observation disabled when omitted")
	fs.DurationVar(&w.Interval, "interval", 10*time.Second, "poll interval, 1s-1h")
	fs.IntVar(&w.MaxFiles, "max-files", 1024, "regular file count limit")
	fs.IntVar(&w.MaxEntries, "max-entries", 4096, "all traversed entries limit")
	fs.Int64Var(&w.MaxFileBytes, "max-file-bytes", 1<<20, "maximum bytes per file")
	fs.Int64Var(&w.MaxScanBytes, "max-scan-bytes", 32<<20, "maximum total bytes per scan")
	fs.BoolVar(&dry, "dry-run", false, "local scanning only, no network or credentials required")
	fs.BoolVar(&once, "once", false, "establish baseline and exit")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	id := regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	if !id.MatchString(c.SiteID) || !id.MatchString(c.ProbeID) {
		return errors.New("site and probe must match [A-Za-z0-9_.-]{1,64}")
	}
	processMonitor, e := probe.NewScopedProcessMonitor(probe.ProcessConfig{RootPIDs: webRoots})
	if e != nil {
		return e
	}
	w.Roots = roots
	watcher, e := probe.NewWatcher(w)
	if e != nil {
		return e
	}
	defer watcher.Close()
	var client *probe.Client
	if !dry {
		c.Runtime = "linux-file-poll"
		var e error
		client, e = probe.New(c)
		if e != nil {
			return e
		}
		if relayAddr != "" {
			host, _, err := net.SplitHostPort(relayAddr)
			if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
				return errors.New("runtime relay must bind an explicit loopback IP")
			}
			token, err := os.ReadFile(relayTokenFile)
			if err != nil || len(token) < 32 || len(token) > 1024 {
				return errors.New("runtime relay token file must contain 32-1024 bytes")
			}
			listener, err := net.Listen("tcp", relayAddr)
			if err != nil {
				return err
			}
			server := &http.Server{Handler: client.RuntimeRelay(string(token)), ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
			go func() { _ = server.Serve(listener) }()
			defer server.Close()
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = client.Close(closeCtx)
		}()
	}
	if once {
		if len(webRoots) > 0 {
			if _, err := processMonitor.Scan(ctx); err != nil {
				fmt.Fprintln(out, "process audit unavailable; Web service continues; inspect /proc permissions and limits")
			}
		}
		_, e = watcher.Scan(ctx)
		if e == nil {
			fmt.Fprintln(out, "baseline complete; no events emitted")
		}
		return e
	}
	report := func(event probe.Event) error {
		if dry {
			fmt.Fprintf(out, "event=%s risk=%d (local observe; path/content omitted)\n", event.EventType, event.RiskLevel)
			return nil
		}
		return client.Report(event)
	}
	if len(webRoots) > 0 {
		go func() {
			_ = processMonitor.Run(ctx, w.Interval, report, func(error) {
				fmt.Fprintln(out, "process audit unavailable; Web service continues; inspect /proc permissions and limits")
			})
		}()
	}
	return watcher.Run(ctx, report, func(error) {
		fmt.Fprintln(out, "scan/report failed; inspect limits, permissions and connectivity (sensitive details omitted)")
	})
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := run(ctx, os.Args[1:], os.Stderr); e != nil && !errors.Is(e, context.Canceled) {
		fmt.Fprintln(os.Stderr, "hips-agent:", e)
		os.Exit(1)
	}
}
