//go:build windows

package site

import "syscall"

// tcpControl keeps Windows builds portable; Go's socket defaults are retained.
func tcpControl(network, address string, c syscall.RawConn) error {
	return nil
}
