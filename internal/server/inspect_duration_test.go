//go:build go1.25

package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

func TestReplayDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(DefaultConfig(), nil)
		a, b := net.Pipe()
		m := mux.New(a, mux.DefaultConfig())
		peer := mux.New(b, mux.DefaultConfig())
		defer m.Close()
		defer peer.Close()
		go func() { _ = m.Run() }()
		go func() { _ = peer.Run() }()

		tun := &Tunnel{ID: "tun", Type: proto.TunnelTypeHTTP, SessionID: "sess", Subdomain: "demo"}
		s.tunnels.Store(tun.Subdomain, tun)
		s.sessions.Store(tun.SessionID, &Session{ID: tun.SessionID, Mux: m, Tunnels: map[string]*Tunnel{tun.ID: tun}})
		s.requestLogs = []RequestLog{{ID: "original", TunnelID: tun.ID, Method: "GET", Path: "/"}}

		const delay = 750 * time.Millisecond
		go func() {
			stream, err := peer.AcceptStream()
			if err != nil {
				return
			}
			defer stream.Close()
			req, err := http.ReadRequest(bufio.NewReader(stream))
			if err != nil {
				return
			}
			req.Body.Close()
			<-time.After(delay) // Virtual time advances while the replay waits.
			_, _ = io.WriteString(stream, "HTTP/1.1 204 No Content\r\n\r\n")
		}()

		log, err := s.ReplayRequest("original")
		if err != nil {
			t.Fatal(err)
		}
		if log.Duration != delay {
			t.Errorf("replay duration = %v, want %v", log.Duration, delay)
		}
	})
}
