package probe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Hold a real mTLS heartbeat while Close flushes a successfully accepted event.
// The run loop then cancels the heartbeat as part of its normal shutdown.
func TestCloseCanceledHeartbeatDoesNotCountFailure(t *testing.T) {
	p := makePKI(t)
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	s := startServer(t, p, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/rasp/heartbeat" {
			close(started)
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		io.WriteString(w, `{"code":200,"data":{"accepted":true,"event_id":"close-event"}}`)
	})
	p.cfg.Endpoint = s.URL
	p.cfg.Timeout = 10 * time.Second
	c, err := New(p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeClient(t, c) })
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("heartbeat did not reach mTLS server")
	}
	e := validEvent()
	e.EventID = "close-event"
	if err := c.Report(e); err != nil {
		t.Fatal(err)
	}
	closeClient(t, c)
	if st := c.Stats(); st.Queued != 1 || st.Delivered != 1 || st.Pending != 0 || st.Failed != 0 {
		t.Fatalf("normal shutdown counted a canceled heartbeat as failure: %+v", st)
	}
}

type heartbeatRoundTrip func(*http.Request) (*http.Response, error)

func (f heartbeatRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type canceledHeartbeatBody struct{ cancel context.CancelFunc }

func (b canceledHeartbeatBody) Read([]byte) (int, error) { b.cancel(); return 0, context.Canceled }
func (b canceledHeartbeatBody) Close() error             { return nil }

func TestHeartbeatCancellationAndGenuineFailureCounts(t *testing.T) {
	for _, mode := range []string{"canceled-before", "canceled-during", "canceled-body", "deadline", "network", "http-rejection", "canceled-network", "canceled-http", "success"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
			}
			if mode == "canceled-before" {
				cancel()
			}
			c := &Client{cfg: Config{Endpoint: "https://controller/api/v1", SiteID: "site1", ProbeID: "probe1", Mode: Block, AllowRemoteBlock: true, HeartbeatInterval: time.Second}}
			c.failed.Store(7)
			c.grantUntil.Store(time.Now().Add(time.Minute).UnixNano())
			c.http = &http.Client{Transport: heartbeatRoundTrip(func(r *http.Request) (*http.Response, error) {
				if mode == "canceled-body" {
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: canceledHeartbeatBody{cancel}}, nil
				}
				if mode == "canceled-during" {
					cancel()
				}
				if r.Context().Err() != nil {
					return nil, r.Context().Err()
				}
				if mode == "canceled-network" || mode == "canceled-http" {
					cancel()
				}
				if mode == "network" || mode == "canceled-network" {
					return nil, errors.New("controlled network failure")
				}
				status := http.StatusOK
				if mode == "http-rejection" || mode == "canceled-http" {
					status = http.StatusServiceUnavailable
				}
				body := `{"code":200,"data":{"id":"probe1","site_id":"site1","block_enabled":true}}`
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			c.heartbeat(ctx)
			want := uint64(7)
			if mode == "deadline" || mode == "network" || mode == "http-rejection" || mode == "canceled-network" || mode == "canceled-http" {
				want++
			}
			if got := c.Stats().Failed; got != want {
				t.Fatalf("Failed=%d want %d", got, want)
			}
			if got := c.canBlock(); got != (mode == "success") {
				t.Fatalf("canBlock=%v after %s", got, mode)
			}
		})
	}
}
