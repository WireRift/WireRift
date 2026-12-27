package mux

import (
	"net"
	"testing"
	"time"
)

// closedPeer returns a mux whose peer has closed its connection, with or
// without a GO_AWAY, and that has failed to write to it. Its read loop has not
// run yet.
func closedPeer(t *testing.T, goodbye bool) *Mux {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peerConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	peer, m := New(peerConn, DefaultConfig()), New(conn, DefaultConfig())
	if goodbye {
		if err := peer.SendGoAway("client_exit", "bye"); err != nil {
			t.Fatal(err)
		}
	}
	peer.Close()
	for i := 0; i < 2000; i++ {
		if m.sendStreamReset(2) != nil {
			return m
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("writing to the closed peer never failed")
	return nil
}

// A mux whose read loop does not end by itself is still shut down.
func TestFailedWriteClosesTheMux(t *testing.T) {
	m := closedPeer(t, false)
	select {
	case <-m.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the mux is still open after a failed write")
	}
	if m.GoAway() != nil {
		t.Error("a GO_AWAY nobody sent")
	}
}
