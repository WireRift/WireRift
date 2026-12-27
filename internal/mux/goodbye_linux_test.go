package mux

import (
	"testing"
	"time"
)

// A visitor's stream sent to a client that is just closing fails, and must not
// cost the client's GO_AWAY: without it the server keeps the client's names
// reserved. Linux only: other systems may drop the unread data themselves.
func TestFailedWriteDoesNotLoseTheGoodbye(t *testing.T) {
	m := closedPeer(t, true)
	time.Sleep(50 * time.Millisecond) // whatever the failed write started
	_ = m.Run()
	if m.GoAway() == nil {
		t.Fatal("the GO_AWAY sent before the connection closed was lost")
	}
}
