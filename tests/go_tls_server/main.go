// Copyright 2026 The pqc-posture-mcp Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil { panic(err) }
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if len(os.Args) > 4 && os.Args[4] == "pqonly" {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:"+os.Args[1], cfg)
	if err != nil { panic(err) }
	fmt.Println("ready go", os.Args[1])
	for {
		c, err := ln.Accept()
		if err != nil { continue }
		go func(c net.Conn) { b := make([]byte, 1); c.Read(b); c.Close() }(c)
	}
}
