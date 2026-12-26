package mux

import (
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/proto"
)

// boundedPipe is one direction of a connection holding at most boundedPipeCap
// bytes in flight.
type boundedPipe struct {
	mu       sync.Mutex
	c        *sync.Cond
	b        []byte
	closed   bool
	paused   bool // the link delivers nothing while paused
	deadline time.Time
}

func newBoundedPipe() *boundedPipe { q := &boundedPipe{}; q.c = sync.NewCond(&q.mu); return q }

const boundedPipeCap = 32 << 10

func (q *boundedPipe) write(p []byte) (n int, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for n < len(p) {
		if q.closed {
			return n, io.ErrClosedPipe
		}
		if !q.deadline.IsZero() && time.Now().After(q.deadline) {
			return n, os.ErrDeadlineExceeded
		}
		k := min(boundedPipeCap-len(q.b), len(p)-n)
		if k == 0 {
			q.c.Wait()
			continue
		}
		q.b = append(q.b, p[n:n+k]...)
		n += k
		q.c.Broadcast()
	}
	return n, nil
}

func (q *boundedPipe) read(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for (len(q.b) == 0 || q.paused) && !q.closed {
		q.c.Wait()
	}
	if q.closed {
		return 0, io.EOF
	}
	n := copy(p, q.b)
	q.b = q.b[n:]
	q.c.Broadcast()
	return n, nil
}

func (q *boundedPipe) set(f func()) { q.mu.Lock(); f(); q.c.Broadcast(); q.mu.Unlock() }

func (q *boundedPipe) full() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.b) == boundedPipeCap
}

type boundedConn struct {
	net.Conn
	in, out *boundedPipe
}

func (c *boundedConn) Read(p []byte) (int, error)  { return c.in.read(p) }
func (c *boundedConn) Write(p []byte) (int, error) { return c.out.write(p) }
func (c *boundedConn) Close() error {
	c.in.set(func() { c.in.closed = true })
	c.out.set(func() { c.out.closed = true })
	return nil
}
func (c *boundedConn) SetWriteDeadline(t time.Time) error {
	c.out.set(func() { c.out.deadline = t })
	time.AfterFunc(time.Until(t)+10*time.Millisecond, func() { c.out.set(func() {}) })
	return nil
}

// runCrossedTransfers: streams 0 and 1 carry a little data (one per direction), streams 2 and
// 3 a healthy transfer that fills the link (one per direction). The link is
// paused until everything is in flight. With abort each receiver has given up on
// its small stream (Reset) before that data reaches it, so each read loop has to
// answer data of an unknown stream while the healthy transfers run.
func runCrossedTransfers(t *testing.T, abort bool) (a, b *Mux) {
	ab, ba := newBoundedPipe(), newBoundedPipe()
	cfg := DefaultConfig()
	cfg.WriteTimeout = 3 * time.Second // default 60 s; only to see the end sooner
	a = New(&boundedConn{in: ba, out: ab}, cfg)
	b = New(&boundedConn{in: ab, out: ba}, cfg)
	go func() { _ = a.Run() }()
	go func() { _ = b.Run() }()
	var as, bs [4]*Stream
	for i := range as {
		as[i], _ = a.OpenStream()
		f, _ := proto.EncodeJSONPayload(proto.FrameStreamOpen, as[i].ID(), &proto.StreamOpen{Protocol: "tcp"})
		if err := a.GetFrameWriter().Write(f); err != nil {
			t.Fatal(err)
		}
		var err error
		if bs[i], err = b.AcceptStream(); err != nil {
			t.Fatal(err)
		}
	}
	ab.set(func() { ab.paused = true })
	ba.set(func() { ba.paused = true })
	if abort {
		_ = as[1].Reset() // a gives up on the stream b is about to send on
		_ = bs[0].Reset() // b gives up on the stream a is about to send on
	}
	_, _ = as[0].Write(make([]byte, 1<<10))
	_, _ = bs[1].Write(make([]byte, 1<<10))
	const total = 200 << 10 // below one window: no credit needed
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = as[2].Write(make([]byte, total)) }()
	go func() { defer wg.Done(); _, _ = bs[3].Write(make([]byte, total)) }()
	for !ab.full() || !ba.full() {
		time.Sleep(time.Millisecond)
	}
	ab.set(func() { ab.paused = false })
	ba.set(func() { ba.paused = false })
	wg.Wait()
	return a, b
}

// Both sides give up a stream while healthy transfers fill the link in both
// directions. Each read loop then has a reset to send; if it waited for the
// writer lock, neither side would read any more and the write timeout would cut
// a connection whose two ends are fine.
func TestAbortedStreamsDoNotDeadlockTheReadLoops(t *testing.T) {
	a, b := runCrossedTransfers(t, true)
	for name, m := range map[string]*Mux{"a": a, "b": b} {
		select {
		case <-m.Done():
			t.Errorf("mux %s was closed: %v", name, m.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	a.Close()
	b.Close()
}

// discardConn swallows writes and never delivers anything.
type discardConn struct{ net.Conn }

func (discardConn) Write(p []byte) (int, error) { return len(p), nil }

// Both sides closing a stream at the same moment must end like one after the
// other: fully closed and no longer registered. A lost update left the stream
// registered for good and, half the time, its reader waiting for an EOF.
func TestSimultaneousCloseFullyClosesTheStream(t *testing.T) {
	c, _ := net.Pipe()
	m := New(discardConn{c}, DefaultConfig())
	defer m.Close()
	for i := 0; i < 50000; i++ {
		s, err := m.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var ready atomic.Int32
		var wg sync.WaitGroup
		wg.Add(2)
		for _, side := range []func(){func() { _ = s.Close() }, s.onCloseFrame} {
			go func() {
				defer wg.Done()
				ready.Add(1)
				for ready.Load() < 2 { // start both at the same instant
					runtime.Gosched()
				}
				side()
			}()
		}
		wg.Wait()
		if st, n := s.state.Load(), m.streamCount.Load(); st != streamStateClosed || n != 0 {
			t.Fatalf("round %d: state = %d (want %d), %d streams still registered", i, st, streamStateClosed, n)
		}
	}
}
