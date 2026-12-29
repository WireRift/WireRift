package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

func TestReplayPreservesRequestTarget(t *testing.T) {
	s := New(DefaultConfig(), nil)
	a, b := net.Pipe()
	m := mux.New(a, mux.DefaultConfig())
	peer := mux.New(b, mux.DefaultConfig())
	defer m.Close()
	defer peer.Close()
	go func() { _ = m.Run() }()
	go func() { _ = peer.Run() }()

	tun := &Tunnel{ID: "test", Type: proto.TunnelTypeHTTP, SessionID: "session", Subdomain: "demo", Inspect: true}
	s.tunnels.Store(tun.Subdomain, tun)
	s.sessions.Store(tun.SessionID, &Session{ID: tun.SessionID, Mux: m, Tunnels: map[string]*Tunnel{tun.ID: tun}})

	for _, target := range []string{"/files/a%2Fb?q=1", "/files/a?"} {
		req := httptest.NewRequest("GET", target, nil)
		s.logRequest(tun, req, &inspectResponseWriter{ResponseWriter: httptest.NewRecorder()}, "192.0.2.1", time.Now())
		// Replay the original and then the record produced by the first replay.
		for i := 0; i < 2; i++ {
			log := s.GetRequestLogs(tun.ID, 1)[0]
			got := make(chan string, 1)
			go func() {
				stream, err := peer.AcceptStream()
				if err != nil {
					return
				}
				defer stream.Close()
				r, err := http.ReadRequest(bufio.NewReader(stream))
				if err != nil {
					return
				}
				got <- r.RequestURI
				_, _ = io.WriteString(stream, "HTTP/1.1 204 No Content\r\n\r\n")
			}()
			if _, err := s.ReplayRequest(log.ID); err != nil {
				t.Fatal(err)
			}
			if uri := <-got; uri != target {
				t.Errorf("replay %d: got %q, want %q", i+1, uri, target)
			}
		}
	}
}
