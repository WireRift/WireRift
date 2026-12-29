package server

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

func TestReplayRejectsIncompleteBody(t *testing.T) {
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

	for _, response := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
	} {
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
			_, _ = io.WriteString(stream, response)
		}()

		log, err := s.ReplayRequest("original")
		if !errors.Is(err, io.ErrUnexpectedEOF) || log != nil {
			t.Errorf("incomplete response %q returned log=%v, err=%v", response, log, err)
		}
		if n := len(s.GetRequestLogs(tun.ID, 0)); n != 1 {
			t.Errorf("got %d logs, want only the original", n)
		}
	}
}
