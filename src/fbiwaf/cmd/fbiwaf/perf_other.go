//go:build !linux

package main

import "net"

func listenFast(network, addr string) (net.Listener, error) {
	return net.Listen(network, addr)
}

func raiseFileDescriptorLimit() (cur, max uint64) {
	return 0, 0
}
