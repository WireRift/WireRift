package client

import (
	"log/slog"
	"net/http"
	"testing"
	"time"
)

// The server gives the local app two minutes to start answering; the client
// must not give up sooner, or a long poll ends in a 502.
func TestClientWaitsAsLongAsTheServerForAnAnswer(t *testing.T) {
	tr, ok := New(Config{}, slog.Default()).httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected transport")
	}
	if tr.ResponseHeaderTimeout != 2*time.Minute {
		t.Errorf("the client waits %v for an answer, want 2m", tr.ResponseHeaderTimeout)
	}
}
