package main

import "net"

// netListen opens a TCP listener on addr.
func netListen(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
