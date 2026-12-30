package rpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/url"
	"os"

	wafpb "fbiwaf/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/resolver"
)

// DialMTLS creates an interoperable gRPC client with server verification and
// a client certificate and starts connecting without waiting for readiness.
// The context is checked before construction; RPCs use their own contexts.
// Callers own the returned connection and must close it. Dial-only options such
// as the obsolete WithBlock are not supported by grpc.NewClient.
func DialMTLS(ctx context.Context, target, certFile, keyFile, serverCAFile string, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(serverCAFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("server CA file contains no valid certificates")
	}
	base := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS12})), grpc.WithLocalDNSResolution()}
	base = append(base, opts...)
	// Match DialContext's default resolver, including custom dialers which
	// expect the original unqualified target instead of DNS-resolved addresses.
	if parsed, err := url.Parse(target); err != nil || resolver.Get(parsed.Scheme) == nil {
		target = "passthrough:///" + target
	}
	conn, err := grpc.NewClient(target, base...)
	if err != nil {
		return nil, err
	}
	conn.Connect()
	return conn, nil
}

// ProbeClient adapts proto probe reports while preserving the transport ACK ID.
type ProbeClient struct {
	RASP wafpb.RaspReportServiceClient
	HIPS wafpb.HIPSReportServiceClient
}

func (c ProbeClient) SendRASP(ctx context.Context, e *wafpb.RASPEvent) (string, error) {
	ack, err := c.RASP.SendRASPEvent(ctx, e)
	if err != nil {
		return "", err
	}
	if ack == nil || !ack.Ok {
		return "", fmt.Errorf("RASP event rejected")
	}
	return ack.EventId, nil
}
func (c ProbeClient) SendHIPS(ctx context.Context, e *wafpb.HIPSEvent) (string, error) {
	ack, err := c.HIPS.SendHIPSEvent(ctx, e)
	if err != nil {
		return "", err
	}
	if ack == nil || !ack.Ok {
		return "", fmt.Errorf("HIPS event rejected")
	}
	return ack.EventId, nil
}
