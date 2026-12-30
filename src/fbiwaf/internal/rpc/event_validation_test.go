package rpc

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wafpb "fbiwaf/internal/pb"
	"fbiwaf/internal/site"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func eventWireClient(t *testing.T, other bool) (*site.Runtime, *grpc.ClientConn) {
	t.Helper()
	rt, sc, sk, ca, client := setup(t)
	// Exercise rejection under an enforcing policy, not monitor mode where an
	// accidental accepted event could never demonstrate a ban side effect.
	cfg := *rt.Config()
	cfg.Mode = "block"
	if err := rt.ReloadChecked(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := rt.Fusion().SetProbeMode("test", "block"); err != nil {
		t.Fatal(err)
	}
	g, err := NewGRPCServer(rt, Config{CertFile: sc, KeyFile: sk, ClientCAFile: ca, AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-a/probe/*", "spiffe://fbiwaf/site/site-b/probe/*"}})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go g.Serve(lis)
	t.Cleanup(g.Stop)
	pair := strings.Split(client, "|")
	if other {
		pair = []string{filepath.Join(filepath.Dir(ca), "client-b.pem"), filepath.Join(filepath.Dir(ca), "client-b-key.pem")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialMTLSReady(ctx, strings.Replace(lis.Addr().String(), "127.0.0.1", "localhost", 1), pair[0], pair[1], ca)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return rt, conn
}

func validRASPEvent() *wafpb.RASPEvent {
	return &wafpb.RASPEvent{SiteId: "site-a", ProbeId: "test", EventId: "event-valid", TraceId: "trace-valid", RiskLevel: wafpb.RiskLevel_RISK_HIGH, HookType: "system", AppPid: "123", Runtime: "go", ClientIp: "192.0.2.50", OccurredAt: time.Now().Unix()}
}

func validHIPSEvent() *wafpb.HIPSEvent {
	return &wafpb.HIPSEvent{SiteId: "site-a", ProbeId: "test", EventId: "event-valid", TraceId: "trace-valid", RiskLevel: wafpb.RiskLevel_RISK_HIGH, EventType: "file_write", Pid: "123", ProcessName: "worker", Path: "/tmp/file", ClientIp: "192.0.2.50", OccurredAt: time.Now().Unix()}
}

func sendWireEvent(t *testing.T, conn *grpc.ClientConn, e proto.Message) (*wafpb.ReportAck, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch e := e.(type) {
	case *wafpb.RASPEvent:
		return wafpb.NewRaspReportServiceClient(conn).SendRASPEvent(ctx, e)
	case *wafpb.HIPSEvent:
		return wafpb.NewHIPSReportServiceClient(conn).SendHIPSEvent(ctx, e)
	default:
		t.Fatalf("unsupported event %T", e)
		return nil, nil
	}
}

func assertNoEventEffects(t *testing.T, rt *site.Runtime) {
	t.Helper()
	if alerts, bans := rt.Fusion().Alerts(), rt.Fusion().Bans(); len(alerts) != 0 || len(bans) != 0 {
		t.Fatalf("rejected/disabled event changed state: alerts=%d bans=%d", len(alerts), len(bans))
	}
}

func TestEventWireCanonicalProbeIdentity(t *testing.T) {
	for _, hips := range []bool{false, true} {
		name := "rasp"
		if hips {
			name = "hips"
		}
		t.Run(name+"/unregistered", func(t *testing.T) {
			rt, conn := eventWireClient(t, true)
			var e proto.Message
			if hips {
				v := validHIPSEvent()
				v.SiteId, v.ProbeId = "site-b", ""
				e = v
			} else {
				v := validRASPEvent()
				v.SiteId, v.ProbeId = "site-b", ""
				e = v
			}
			if _, err := sendWireEvent(t, conn, e); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("unregistered certificate probe: got %v, want InvalidArgument", err)
			}
			assertNoEventEffects(t, rt)
		})
		t.Run(name+"/off", func(t *testing.T) {
			rt, conn := eventWireClient(t, false)
			if err := rt.Fusion().SetProbeMode("test", "off"); err != nil {
				t.Fatal(err)
			}
			var e proto.Message
			if hips {
				v := validHIPSEvent()
				v.ProbeId = ""
				e = v
			} else {
				v := validRASPEvent()
				v.ProbeId = ""
				e = v
			}
			ack, err := sendWireEvent(t, conn, e)
			if err != nil || ack == nil || !ack.Ok || ack.Msg != "probe mode off" {
				t.Fatalf("certificate-owned off mode: ack=%v err=%v", ack, err)
			}
			assertNoEventEffects(t, rt)
		})
	}
}

func TestEventWireValidation(t *testing.T) {
	tests := []struct {
		name string
		code codes.Code
		rasp func(*wafpb.RASPEvent)
		hips func(*wafpb.HIPSEvent)
	}{
		{"site-required", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.SiteId = "" }, func(e *wafpb.HIPSEvent) { e.SiteId = "" }},
		{"cross-site", codes.PermissionDenied, func(e *wafpb.RASPEvent) { e.SiteId = "site-b" }, func(e *wafpb.HIPSEvent) { e.SiteId = "site-b" }},
		{"wrong-probe", codes.PermissionDenied, func(e *wafpb.RASPEvent) { e.ProbeId = "other" }, func(e *wafpb.HIPSEvent) { e.ProbeId = "other" }},
		{"trace-empty", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.TraceId = "" }, func(e *wafpb.HIPSEvent) { e.TraceId = "" }},
		{"trace-long", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.TraceId = strings.Repeat("x", 129) }, func(e *wafpb.HIPSEvent) { e.TraceId = strings.Repeat("x", 129) }},
		{"event-id-long", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.EventId = strings.Repeat("x", 65) }, func(e *wafpb.HIPSEvent) { e.EventId = strings.Repeat("x", 65) }},
		{"type-empty", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.HookType = "" }, func(e *wafpb.HIPSEvent) { e.EventType = "" }},
		{"type-blank", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.HookType = " " }, func(e *wafpb.HIPSEvent) { e.EventType = " " }},
		{"type-long", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.HookType = strings.Repeat("x", 129) }, func(e *wafpb.HIPSEvent) { e.EventType = strings.Repeat("x", 129) }},
		{"risk-invalid", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.RiskLevel = 99 }, func(e *wafpb.HIPSEvent) { e.RiskLevel = 99 }},
		{"pid-negative", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.AppPid = "-1" }, func(e *wafpb.HIPSEvent) { e.Pid = "-1" }},
		{"pid-nonnumeric", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.AppPid = "12x" }, func(e *wafpb.HIPSEvent) { e.Pid = "12x" }},
		{"pid-overflow", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.AppPid = strings.Repeat("9", 32) }, func(e *wafpb.HIPSEvent) { e.Pid = strings.Repeat("9", 32) }},
		{"pid-plus", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.AppPid = "+123" }, func(e *wafpb.HIPSEvent) { e.Pid = "+123" }},
		{"time-negative", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.OccurredAt = -1 }, func(e *wafpb.HIPSEvent) { e.OccurredAt = -1 }},
		{"time-old", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.OccurredAt = time.Now().Add(-2 * time.Hour).Unix() }, func(e *wafpb.HIPSEvent) { e.OccurredAt = time.Now().Add(-2 * time.Hour).Unix() }},
		{"time-future", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.OccurredAt = time.Now().Add(10 * time.Minute).Unix() }, func(e *wafpb.HIPSEvent) { e.OccurredAt = time.Now().Add(10 * time.Minute).Unix() }},
		{"time-overflow", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.OccurredAt = 1<<63 - 1 }, func(e *wafpb.HIPSEvent) { e.OccurredAt = 1<<63 - 1 }},
		{"ip-invalid", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.ClientIp = "not-an-ip" }, func(e *wafpb.HIPSEvent) { e.ClientIp = "not-an-ip" }},
		{"ip-scoped", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.ClientIp = "fe80::1%eth0" }, func(e *wafpb.HIPSEvent) { e.ClientIp = "fe80::1%eth0" }},
		{"statement-long", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.Statement = strings.Repeat("x", 65537) }, nil},
		{"stack-long", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.StackTrace = strings.Repeat("x", 65537) }, nil},
		{"runtime-long", codes.InvalidArgument, func(e *wafpb.RASPEvent) { e.Runtime = strings.Repeat("x", 33) }, nil},
		{"path-long", codes.InvalidArgument, nil, func(e *wafpb.HIPSEvent) { e.Path = strings.Repeat("x", 4097) }},
		{"process-long", codes.InvalidArgument, nil, func(e *wafpb.HIPSEvent) { e.ProcessName = strings.Repeat("x", 257) }},
	}
	rt, conn := eventWireClient(t, false)
	for _, tc := range tests {
		if tc.rasp != nil {
			t.Run("rasp/"+tc.name, func(t *testing.T) {
				e := validRASPEvent()
				e.EventId = "rasp-" + tc.name
				tc.rasp(e)
				if _, err := sendWireEvent(t, conn, e); status.Code(err) != tc.code {
					t.Errorf("got %v, want %v", err, tc.code)
				}
				assertNoEventEffects(t, rt)
			})
		}
		if tc.hips != nil {
			t.Run("hips/"+tc.name, func(t *testing.T) {
				e := validHIPSEvent()
				e.EventId = "hips-" + tc.name
				tc.hips(e)
				if _, err := sendWireEvent(t, conn, e); status.Code(err) != tc.code {
					t.Errorf("got %v, want %v", err, tc.code)
				}
				assertNoEventEffects(t, rt)
			})
		}
	}
	t.Run("oversized-wire-event", func(t *testing.T) {
		for _, e := range []proto.Message{validRASPEvent(), validHIPSEvent()} {
			unknown := protowire.AppendTag(nil, 100, protowire.BytesType)
			unknown = protowire.AppendBytes(unknown, make([]byte, 1<<20))
			e.ProtoReflect().SetUnknown(unknown)
			if _, err := sendWireEvent(t, conn, e); status.Code(err) != codes.InvalidArgument {
				t.Errorf("%T oversized message: got %v, want InvalidArgument", e, err)
			}
			assertNoEventEffects(t, rt)
		}
	})
}

func TestEventWireValidLegacyAndReporterEvents(t *testing.T) {
	for _, hips := range []bool{false, true} {
		rt, conn := eventWireClient(t, false)
		var e proto.Message
		if hips {
			e = validHIPSEvent()
		} else {
			e = validRASPEvent()
		}
		ack, err := sendWireEvent(t, conn, e)
		if err != nil || ack == nil || !ack.Ok || ack.EventId != "event-valid" {
			t.Fatalf("valid %T reporter: ack=%v err=%v", e, ack, err)
		}
		if len(rt.Fusion().Alerts()) != 1 {
			t.Fatal("valid event did not create one alert")
		}
	}
	// Empty optional PID, timestamp and probe ID remain compatible. The probe
	// still comes from mTLS, and absent client IP cannot create an automatic ban.
	rt, conn := eventWireClient(t, false)
	e := validRASPEvent()
	e.AppPid, e.ProbeId, e.ClientIp, e.OccurredAt = "", "", "", 0
	if ack, err := sendWireEvent(t, conn, e); err != nil || ack == nil || !ack.Ok {
		t.Fatalf("legacy event: ack=%v err=%v", ack, err)
	}
	if len(rt.Fusion().Alerts()) != 1 || len(rt.Fusion().Bans()) != 0 {
		t.Fatal("legacy event must record one alert without a ban")
	}
}

func TestPredictWireBodyLimit(t *testing.T) {
	_, conn := eventWireClient(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := wafpb.NewSemanticEngineServiceClient(conn).Predict(ctx, &wafpb.HTTPContext{SiteId: "site-a", Method: "POST", Uri: "/", RawBody: make([]byte, (8<<20)+1)})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized Predict body: got %v, want InvalidArgument", err)
	}
}
