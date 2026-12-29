package client

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/wirerift/wirerift/internal/proto"
)

type incompleteResponseTransport string

func (r incompleteResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return http.ReadResponse(bufio.NewReader(strings.NewReader(string(r))), req)
}
func recordHTTPResponse(t *testing.T, wire string) (Exchange, string) {
	t.Helper()
	c, peer := makeConnectedClient(t)
	defer c.currentMux().Close()
	defer peer.Close()
	seen := make(chan Exchange, 1)
	c.config.OnExchange = func(x Exchange) { seen <- x }
	c.config.CaptureBody = 100
	c.httpClient.Transport = incompleteResponseTransport(wire)
	c.tunnels.Store("tun", &Tunnel{ID: "tun", LocalAddr: "example.invalid", Type: proto.TunnelTypeHTTP, client: c})
	st, e := peer.OpenStream()
	if e != nil {
		t.Fatal(e)
	}
	f, e := proto.EncodeJSONPayload(proto.FrameStreamOpen, st.ID(), proto.StreamOpen{TunnelID: "tun", Protocol: "http"})
	if e != nil {
		t.Fatal(e)
	}
	if e := peer.GetFrameWriter().Write(f); e != nil {
		t.Fatal(e)
	}
	local, e := c.currentMux().AcceptStream()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := io.WriteString(st, "GET / HTTP/1.1\r\nHost: demo\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { c.handleStream(local); close(done) }()
	data, e := io.ReadAll(st)
	if e != nil {
		t.Fatal(e)
	}
	<-done
	return <-seen, string(data)
}
func TestRecordedResponseFailure(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
	good, _ := recordHTTPResponse(t, head+"abcd")
	if good.Error != "" || good.Status != 200 {
		t.Fatal("complete response", good)
	}
	bad, _ := recordHTTPResponse(t, head+"abc")
	if bad.Error == "" {
		t.Errorf("incomplete response recorded status=%d without an error", bad.Status)
	}
}
