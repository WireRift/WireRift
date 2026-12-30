package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResponseDropsConnectionHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	resp := &http.Response{StatusCode: 200, ContentLength: 2, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{
		"Connection": {"close, X-Hop"}, "X-Hop": {"1"}, "Keep-Alive": {"timeout=5"}, "X-Keep": {"kept"}, "Set-Cookie": {"a=1", "b=2"},
	}}
	if err := WriteResponse(rec, resp); err != nil {
		t.Fatal(err)
	}
	h := rec.Header()
	for _, name := range []string{"Connection", "X-Hop", "Keep-Alive"} {
		if h.Get(name) != "" {
			t.Errorf("%s reached the visitor: %q", name, h.Get(name))
		}
	}
	if h.Get("X-Keep") != "kept" || len(h.Values("Set-Cookie")) != 2 {
		t.Errorf("ordinary headers lost: %v", h)
	}
}

// The headers of an event stream go out before its first event.
func TestEventStreamHeadersAreSentAtOnce(t *testing.T) {
	rec := httptest.NewRecorder()
	body, w := io.Pipe()
	flushed := make(chan bool, 1)
	go func() {
		_, _ = w.Write(nil) // returns once the copy loop reads, after the headers
		flushed <- rec.Flushed
		w.Close()
	}()
	if err := WriteResponse(rec, &http.Response{StatusCode: 200, ContentLength: -1, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: body}); err != nil {
		t.Fatal(err)
	}
	if !<-flushed {
		t.Error("the headers waited for the first event")
	}
}

func TestReplayRefusesUncapturedBody(t *testing.T) {
	s := New(DefaultConfig(), nil)
	for _, size := range []int64{3, -1} {
		s.requestLogs = []RequestLog{{ID: "original", TunnelID: "tun", Method: "POST", Path: "/", ReqSize: size}}
		if _, err := s.ReplayRequest("original"); err == nil || !strings.Contains(err.Error(), "not captured") {
			t.Errorf("size %d: %v", size, err)
		}
	}
}

func TestDomainWithTrailingDot(t *testing.T) {
	if got := extractSubdomain("app.example.com", "Example.com."); got != "app" {
		t.Errorf("subdomain %q", got)
	}
	if _, err := normalizeCustomDomain("app.example.com", "example.com."); err == nil {
		t.Error("a name under the server's own domain was accepted")
	}
}
