package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type grpcTransport struct {
	conn *grpc.ClientConn
	rasp wafpb.RaspReportServiceClient
	hips wafpb.HIPSReportServiceClient
}

func newGRPCTransport(cfg Config, tc *tls.Config) (*grpcTransport, error) {
	if _, _, err := net.SplitHostPort(cfg.GRPCTarget); err != nil {
		return nil, errors.New("probe: gRPC target must be host:port")
	}
	conn, err := grpc.NewClient(cfg.GRPCTarget, grpc.WithTransportCredentials(credentials.NewTLS(tc.Clone())), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16384), grpc.MaxCallSendMsgSize(128<<10)))
	if err != nil {
		return nil, err
	}
	return &grpcTransport{conn: conn, rasp: wafpb.NewRaspReportServiceClient(conn), hips: wafpb.NewHIPSReportServiceClient(conn)}, nil
}
func (g *grpcTransport) close() { _ = g.conn.Close() }
func (g *grpcTransport) send(ctx context.Context, p packet) error {
	var e Event
	if json.Unmarshal(p.body, &e) != nil {
		return errors.New("probe: corrupt queued event")
	}
	var ack *wafpb.ReportAck
	var err error
	if p.route == "/rasp/events" {
		ack, err = g.rasp.SendRASPEvent(ctx, &wafpb.RASPEvent{EventId: e.EventID, OccurredAt: e.OccurredAt, ProbeId: e.ProbeID, TraceId: e.TraceID, SiteId: e.SiteID, AppPid: e.AppPID, Runtime: e.Runtime, HookType: e.HookType, Statement: e.Statement, ClientIp: e.ClientIP, RiskLevel: wafpb.RiskLevel(e.RiskLevel), ActionBlocked: e.ActionBlocked, IsMirrorTraffic: e.IsMirrorTraffic})
	} else {
		ack, err = g.hips.SendHIPSEvent(ctx, &wafpb.HIPSEvent{EventId: e.EventID, OccurredAt: e.OccurredAt, ProbeId: e.ProbeID, TraceId: e.TraceID, SiteId: e.SiteID, Pid: e.AppPID, ProcessName: e.ProcessName, EventType: e.EventType, Path: e.Path, ClientIp: e.ClientIP, RiskLevel: wafpb.RiskLevel(e.RiskLevel), IsMirrorTraffic: e.IsMirrorTraffic})
	}
	if err != nil {
		return err
	}
	if ack == nil || !ack.Ok || ack.EventId != p.id {
		return errors.New("probe: gRPC acknowledgement mismatch")
	}
	return nil
}
