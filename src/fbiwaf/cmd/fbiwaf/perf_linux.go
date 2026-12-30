//go:build linux

package main

import (
	"context"
	"net"
	"syscall"
)

const (
	soReusePort = 15 // Linux SO_REUSEPORT
	tcpQuickAck = 12 // Linux TCP_QUICKACK
)

// listenFast opens a TCP listener tuned for maximum multi-core Linux throughput:
// SO_REUSEADDR + SO_REUSEPORT + TCP_NODELAY + TCP_QUICKACK.
func listenFast(network, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(netw, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpQuickAck, 1)
			}); err != nil {
				sockErr = err
			}
			return sockErr
		},
	}
	return lc.Listen(context.Background(), network, addr)
}

// raiseFileDescriptorLimit raises soft RLIMIT_NOFILE up to the hard limit (capped
// at 1,048,576) so high-concurrency CC defense never stalls on the default 1024 FD cap.
func raiseFileDescriptorLimit() (cur, max uint64) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, 0
	}
	target := rl.Max
	const capFDs uint64 = 1048576
	if target > capFDs {
		target = capFDs
	}
	if rl.Cur < target {
		rl.Cur = target
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
		_ = syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl)
	}
	return rl.Cur, rl.Max
}
