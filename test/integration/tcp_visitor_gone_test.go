package integration

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/auth"
	"github.com/wirerift/wirerift/internal/client"
	"github.com/wirerift/wirerift/internal/server"
)

// A TCP service that only pushes must learn soon that its visitor has left,
// while a visitor that merely finished sending still gets the whole answer.
func TestTCPPushEndsWhenVisitorLeaves(t *testing.T) {
	for _, leaves := range []bool{false, true} {
		name := "half-close"
		if leaves {
			name = "gone"
		}
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			const ticks = 50
			stop, ended := make(chan struct{}), make(chan struct{})
			defer close(stop)
			go func() {
				defer close(ended)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				for n := 0; err == nil && (leaves || n < ticks); n++ {
					select {
					case <-stop:
						return
					case <-time.After(10 * time.Millisecond):
					}
					_, err = conn.Write([]byte("tick"))
				}
			}()

			am := auth.NewManager()
			cfg := server.DefaultConfig()
			cfg.ControlAddr, cfg.HTTPAddr, cfg.AuthManager = "127.0.0.1:0", "127.0.0.1:0", am
			cfg.TCPAddrRange = "21400-21420"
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
			tun, err := c.TCP(ln.Addr().String(), 0)
			if err != nil {
				t.Fatal(err)
			}
			visitor, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tun.Port)))
			if err != nil {
				t.Fatal(err)
			}
			defer visitor.Close()
			_ = visitor.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(visitor, make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
			if !leaves {
				if err := visitor.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				rest, err := io.ReadAll(visitor)
				if err != nil || len(rest) != (ticks-1)*4 {
					t.Errorf("got %d more bytes, err=%v; want %d", len(rest), err, (ticks-1)*4)
				}
				return
			}
			visitor.Close()
			start := time.Now()
			select {
			case <-ended:
				t.Logf("ended after %v", time.Since(start).Round(time.Millisecond))
			case <-time.After(5 * time.Second):
				t.Error("the service was still pushing 5 s after the visitor left")
			}
		})
	}
}
