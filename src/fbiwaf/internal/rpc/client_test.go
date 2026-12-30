package rpc

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// NewClient is lazy and does not support WithBlock. Tests needing a live
// authenticated transport explicitly wait for Ready with their existing limit.
func dialMTLSReady(ctx context.Context, target, cert, key, ca string) (*grpc.ClientConn, error) {
	conn, err := DialMTLS(ctx, target, cert, key, ca)
	if err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		state := conn.GetState()
		if state == connectivity.Ready {
			return conn, nil
		}
		if state == connectivity.Idle {
			conn.Connect()
		}
		if !conn.WaitForStateChange(ctx, state) {
			_ = conn.Close()
			return nil, ctx.Err()
		}
	}
}

func TestMTLSReadyWaitsForHandshakeAndHonorsContext(t *testing.T) {
	rt, sc, sk, ca, client := setup(t)
	pair := strings.Split(client, "|")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target := strings.Replace(listener.Addr().String(), "127.0.0.1", "localhost", 1)
	// The production helper remains non-blocking even if the peer never
	// completes TLS; readiness is an explicit requirement of these tests.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialMTLS(ctx, target, pair[0], pair[1], ca)
	if err != nil {
		t.Fatal(err)
	}
	if state := conn.GetState(); state == connectivity.Ready {
		t.Fatal("bare TCP listener reported mTLS readiness")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	// A TCP listener without a TLS/gRPC server is not transport readiness.
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	conn, err = dialMTLSReady(ctx, target, pair[0], pair[1], ca)
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("uncompleted handshake returned ready: conn=%v err=%v", conn, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if conn, err := dialMTLSReady(ctx, target, pair[0], pair[1], ca); conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled dial succeeded: conn=%v err=%v", conn, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	stopCancel := time.AfterFunc(50*time.Millisecond, cancel)
	defer stopCancel.Stop()
	if conn, err := dialMTLSReady(ctx, target, pair[0], pair[1], ca); conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight cancellation ignored: conn=%v err=%v", conn, err)
	}
	server, err := NewGRPCServer(rt, Config{CertFile: sc, KeyFile: sk, ClientCAFile: ca, AllowedSPIFFEIDs: []string{"spiffe://fbiwaf/site/site-a/probe/*"}})
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	defer server.Stop()
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err = dialMTLSReady(ctx, target, pair[0], pair[1], ca)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if state := conn.GetState(); state != connectivity.Ready {
		t.Fatalf("dial returned before real mTLS readiness: %v", state)
	}
}
