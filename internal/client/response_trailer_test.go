package client

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHTTPResponsePreservesTrailers(t *testing.T) {
	for _, declaration := range []string{"Trailer: X-Check\r\n", ""} {
		const body = "3\r\nabc\r\n0\r\nX-Check: ok\r\n\r\n"
		exchange, wire := recordHTTPResponse(t, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"+declaration+"\r\n"+body)
		if exchange.Error != "" {
			t.Fatal(exchange.Error)
		}
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(wire)), nil)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(payload) != "abc" {
			t.Fatalf("body=%q err=%v", payload, err)
		}
		if got := resp.Trailer.Get("X-Check"); got != "ok" {
			t.Errorf("declaration=%q: trailer=%q, want ok", declaration, got)
		}
	}
}
