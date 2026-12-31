package client

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/mux"
	"github.com/wirerift/wirerift/internal/proto"
)

// visit relays one raw request to app and returns the visitor's side of the
// stream and what the client reports about the exchange.
func visit(t *testing.T, app http.HandlerFunc, request string) (*mux.Stream, <-chan Exchange) {
	t.Helper()
	srv := httptest.NewServer(app)
	c, peer := makeConnectedClient(t)
	t.Cleanup(func() {
		_ = peer.Close()
		_ = c.currentMux().Close()
		srv.CloseClientConnections()
		srv.Close()
	})
	seen := make(chan Exchange, 1)
	c.config.OnExchange = func(x Exchange) { seen <- x }
	c.tunnels.Store("tun", &Tunnel{ID: "tun", LocalAddr: strings.TrimPrefix(srv.URL, "http://"), Type: proto.TunnelTypeHTTP, client: c})
	st, err := peer.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	f, err := proto.EncodeJSONPayload(proto.FrameStreamOpen, st.ID(), proto.StreamOpen{TunnelID: "tun", Protocol: "http"})
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.GetFrameWriter().Write(f); err != nil {
		t.Fatal(err)
	}
	local, err := c.currentMux().AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	go c.handleStream(local)
	if _, err := io.WriteString(st, request); err != nil {
		t.Fatal(err)
	}
	return st, seen
}

func await[T any](t *testing.T, ch <-chan T, what string) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out: %s", what)
	}
	return v
}

// The local app must learn that the visitor left even while it has nothing to
// send, and the exchange must not be reported as a failure of the app.
func TestVisitorLeavingEndsQuietLocalRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers bool
		status  int
	}{{"event stream", true, 200}, {"no answer yet", false, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			arrived, left := make(chan struct{}), make(chan struct{})
			st, seen := visit(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.answers {
					w.Header().Set("Content-Type", "text/event-stream")
					w.(http.Flusher).Flush()
				}
				close(arrived)
				<-r.Context().Done()
				close(left)
			}, "GET /events HTTP/1.1\r\nHost: demo\r\n\r\n")
			await(t, arrived, "request at the app")
			if tc.answers {
				resp, err := http.ReadResponse(bufio.NewReader(st), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
			}
			_ = st.Reset() // what the server does when the visitor goes away
			await(t, left, "end of the local request")
			if x := await(t, seen, "exchange"); x.Status != tc.status || x.Error != "" {
				t.Errorf("status=%d error=%q, want %d and no error", x.Status, x.Error, tc.status)
			}
		})
	}
}

// A visitor who aborts a download is not a failure of the local app either.
func TestVisitorAbortingDownloadKeepsStatus(t *testing.T) {
	st, seen := visit(t, func(w http.ResponseWriter, _ *http.Request) {
		buf := make([]byte, 32<<10)
		for {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}, "GET /big HTTP/1.1\r\nHost: demo\r\n\r\n")
	if _, err := io.ReadFull(st, make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	_ = st.Reset()
	if x := await(t, seen, "exchange"); x.Status != 200 || x.Error != "" {
		t.Errorf("status=%d error=%q", x.Status, x.Error)
	}
}

func TestRequestWithoutAcceptEncodingStaysSo(t *testing.T) {
	got := make(chan []string, 1)
	st, _ := visit(t, func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Values("Accept-Encoding")
		_, _ = io.WriteString(w, "ok")
	}, "GET / HTTP/1.1\r\nHost: demo\r\n\r\n")
	if v := await(t, got, "request at the app"); len(v) != 0 {
		t.Errorf("the client added Accept-Encoding %q", v)
	}
	_, _ = io.Copy(io.Discard, st)
}
