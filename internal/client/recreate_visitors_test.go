package client

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

func acceptGatedClient(t *testing.T, l net.Listener) *mux.Mux {
	conn, err := l.Accept()
	if err != nil {
		t.Error(err)
		return nil
	}
	if err := proto.ReadMagic(conn); err != nil {
		t.Error(err)
		return nil
	}
	m := mux.New(conn, mux.DefaultConfig())
	go func() { _ = m.Run() }()
	<-m.ControlFrame() // AUTH_REQ
	f, _ := proto.EncodeJSONPayload(proto.FrameAuthRes, proto.ControlStreamID, &proto.AuthResponse{OK: true, SessionID: "s", MaxTunnels: 10})
	_ = m.GetFrameWriter().Write(f)
	return m
}

func answerTunnel(m *mux.Mux, id string) {
	f, _ := proto.EncodeJSONPayload(proto.FrameTunnelRes, proto.ControlStreamID, &proto.TunnelResponse{OK: true, TunnelID: id, Type: proto.TunnelTypeHTTP, PublicURL: "http://" + id + ".example"})
	_ = m.GetFrameWriter().Write(f)
}

// visitTunnel sends one visitor request through tunnel id and delivers its status.
func visitTunnel(m *mux.Mux, id string) <-chan string {
	got := make(chan string, 1)
	go func() {
		st, err := m.OpenStream()
		if err != nil {
			got <- err.Error()
			return
		}
		f, _ := proto.EncodeJSONPayload(proto.FrameStreamOpen, st.ID(), &proto.StreamOpen{TunnelID: id, StreamID: st.ID(), Protocol: "http"})
		_ = m.GetFrameWriter().Write(f)
		_, _ = io.WriteString(st, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(st), nil)
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		resp.Body.Close()
		got <- resp.Status
	}()
	return got
}

// Tunnels are re-created one after the other, and one that is refused is retried
// for many seconds. Visitors of a tunnel that is already back must be served
// meanwhile, even one whose stream overtakes the tunnel response.
func TestVisitorsServedWhileOtherTunnelsAreRecreated(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hi") }))
	defer local.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	muxes := make(chan *mux.Mux, 2)
	go func() { muxes <- acceptGatedClient(t, l); muxes <- acceptGatedClient(t, l) }()

	cfg := DefaultConfig()
	cfg.ServerAddr, cfg.Token, cfg.ReconnectInterval = l.Addr().String(), "t", 10*time.Millisecond
	c := New(cfg, nil)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	first := <-muxes
	for _, id := range []string{"a", "b"} {
		go func() { <-first.ControlFrame(); answerTunnel(first, id) }()
		if _, err := c.HTTP(strings.TrimPrefix(local.URL, "http://")); err != nil {
			t.Fatal(err)
		}
	}

	first.Close()
	second := <-muxes
	<-second.ControlFrame()
	early := visitTunnel(second, "a2") // the server routes to a2 before its response is out
	answerTunnel(second, "a2")
	<-second.ControlFrame() // the other tunnel's answer is withheld
	late := visitTunnel(second, "a2")
	for name, visit := range map[string]<-chan string{"early": early, "late": late} {
		select {
		case got := <-visit:
			if got != "200 OK" {
				t.Errorf("%s visitor: %s", name, got)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s visitor was not served while the other tunnel was pending", name)
		}
	}
	answerTunnel(second, "b2")
}
