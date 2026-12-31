package clientui

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wirerift/wirerift/internal/client"
)

func TestReplayDoesNotInventAcceptEncoding(t *testing.T) {
	seen := make(chan []string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Values("Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = io.WriteString(z, "packed")
			_ = z.Close()
		}
	}))
	defer srv.Close()
	m := NewManager(client.DefaultConfig(), nil, nil)
	for i, h := range []http.Header{{}, {"Accept-Encoding": {"gzip, br"}}} {
		m.record(client.Exchange{Kind: "http", Method: "GET", Path: "/", LocalAddr: strings.TrimPrefix(srv.URL, "http://"), ReqHeader: h})
		res, err := m.Replay(m.lastID)
		if err != nil || res.Error != "" {
			t.Fatal(err, res.Error)
		}
		if got, want := strings.Join(<-seen, "|"), h.Get("Accept-Encoding"); got != want {
			t.Errorf("the app saw Accept-Encoding %q, want %q", got, want)
		}
		if i == 1 && (res.Response.Body != "packed" || len(res.Response.Headers["Content-Encoding"]) != 1) {
			t.Errorf("compressed answer shown as %+v", res.Response)
		}
	}
}
