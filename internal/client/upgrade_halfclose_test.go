package client

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

func upgradeHalfClose(t *testing.T, half bool, payload string) string {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	backendDone := make(chan struct{})
	go func() {
		defer close(backendDone)
		conn, e := ln.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		req, e := http.ReadRequest(r)
		if e != nil {
			return
		}
		req.Body.Close()
		if _, e = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); e != nil {
			return
		}
		if half {
			_, _ = io.Copy(io.Discard, r)
		}
		_, _ = io.WriteString(conn, payload)
	}()
	a, b := net.Pipe()
	m, p := mux.New(a, mux.DefaultConfig()), mux.New(b, mux.DefaultConfig())
	go func() { _ = m.Run() }()
	go func() { _ = p.Run() }()
	defer m.Close()
	defer p.Close()
	c := New(DefaultConfig(), nil)
	defer c.Close()
	c.tunnels.Store("one", &Tunnel{ID: "one", LocalAddr: ln.Addr().String(), Type: proto.TunnelTypeHTTP, client: c})
	go c.handleStreams(m)
	st, e := p.OpenStream()
	if e != nil {
		t.Fatal(e)
	}
	f, _ := proto.EncodeJSONPayload(proto.FrameStreamOpen, st.ID(), proto.StreamOpen{TunnelID: "one", Protocol: "http"})
	if e = p.GetFrameWriter().Write(f); e != nil {
		t.Fatal(e)
	}
	if _, e = io.WriteString(st, "GET /ws HTTP/1.1\r\nHost: local.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	if half {
		if e = st.Close(); e != nil {
			t.Fatal(e)
		}
	}
	body, e := io.ReadAll(st)
	if e != nil {
		t.Fatal(e)
	}
	_ = st.Close()
	<-backendDone
	return string(body)
}

func TestUpgradeHalfCloseKeepsBackendReply(t *testing.T) {
	if got := upgradeHalfClose(t, true, "FINAL"); !strings.Contains(got, "FINAL") {
		t.Fatalf("final reply lost: %q", got)
	}
}
