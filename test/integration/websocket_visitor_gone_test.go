package integration

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/auth"
	"github.com/wirerift/wirerift/internal/client"
	"github.com/wirerift/wirerift/internal/server"
)

// A local app that only pushes and never reads must still learn soon that its
// visitor has left: its writes have to start failing.
func TestWebSocketPushEndsWhenVisitorLeaves(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		for err == nil {
			time.Sleep(20 * time.Millisecond)
			_, err = conn.Write([]byte("\x81\x04tick"))
		}
	}()

	am := auth.NewManager()
	cfg := server.DefaultConfig()
	cfg.ControlAddr, cfg.HTTPAddr, cfg.AuthManager = "127.0.0.1:0", "127.0.0.1:0", am
	srv := server.New(cfg, nil)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	ccfg := client.DefaultConfig()
	ccfg.ServerAddr, ccfg.Token = srv.ControlAddr(), am.DevToken()
	c := client.New(ccfg, nil)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.HTTP(ln.Addr().String(), client.WithSubdomain("push")); err != nil {
		t.Fatal(err)
	}

	visitor, err := net.Dial("tcp", srv.HTTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	_, _ = io.WriteString(visitor, "GET / HTTP/1.1\r\nHost: push."+cfg.Domain+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	_ = visitor.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(visitor)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	if _, err := io.ReadFull(br, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	visitor.Close()
	start := time.Now()
	select {
	case <-ended:
		t.Logf("ended after %v", time.Since(start).Round(time.Millisecond))
	case <-time.After(10 * time.Second):
		t.Error("the app was still pushing 10 s after the visitor left")
	}
}
