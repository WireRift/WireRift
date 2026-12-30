package clientui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/wirerift/wirerift/internal/client"
)

type shortResponseTransport struct{}

func (shortResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	const wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc"
	return http.ReadResponse(bufio.NewReader(strings.NewReader(wire)), req)
}

func TestReplayReportsIncompleteResponse(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = shortResponseTransport{}
	t.Cleanup(func() { http.DefaultTransport = old })

	m := NewManager(client.DefaultConfig(), nil, nil)
	m.record(client.Exchange{Kind: "http", Method: "GET", LocalAddr: "example.invalid", Path: "/"})
	res, err := m.Replay(1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Error, io.ErrUnexpectedEOF.Error()) {
		t.Errorf("incomplete response returned status %d and error %q", res.Status, res.Error)
	}
}

func TestGzipPreviewLimit(t *testing.T) {
	const limit = 4 * captureBody
	for _, size := range []int{limit, limit + 1} {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := io.WriteString(w, strings.Repeat("x", size)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		got := message(http.Header{"Content-Encoding": {"gzip"}}, buf.Bytes(), false)
		if len(got.Body) != limit || got.Truncated != (size > limit) {
			t.Errorf("decoded %d bytes: displayed %d, truncated=%t", size, len(got.Body), got.Truncated)
		}
	}
}

func TestReplayDoesNotInventUserAgent(t *testing.T) {
	seen := make(chan string, 2)
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			req, err := http.ReadRequest(bufio.NewReader(b))
			if err != nil {
				seen <- "PARSE ERROR"
				return
			}
			seen <- req.Header.Get("User-Agent")
			req.Body.Close()
			_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		}()
		return a, nil
	}}
	old := http.DefaultTransport
	http.DefaultTransport = tr
	defer func() { http.DefaultTransport = old; tr.CloseIdleConnections() }()
	m := NewManager(client.DefaultConfig(), nil, nil)
	replay := func(h http.Header) string {
		m.record(client.Exchange{Kind: "http", Method: "GET", Path: "/", LocalAddr: "example.invalid:80", ReqHeader: h})
		rows, _ := m.Traffic(0)
		r, e := m.Replay(rows[len(rows)-1].ID)
		if e != nil || r.Error != "" || r.Status != 200 {
			t.Fatal("replay", e, r)
		}
		return <-seen
	}
	if got := replay(http.Header{"User-Agent": {"Recorded-Agent"}}); got != "Recorded-Agent" {
		t.Fatal("control", got)
	}
	got := replay(nil)
	if got != "" {
		t.Errorf("replay invented User-Agent %q", got)
	}
}
