//go:build linux

package site

import "syscall"

// tcpControl enables TCP_NODELAY and Linux TCP_QUICKACK for low-latency proxying.
func tcpControl(network, address string, c syscall.RawConn) error {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil
	}
	return c.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 12, 1)
	})
}
