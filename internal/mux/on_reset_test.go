package mux

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wirerift/wirerift/internal/proto"
)

// OnReset must run exactly once however the stream is cut off, also when it is
// registered too late, and never for a stream that ends normally.
func TestOnReset(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(local, remote *Stream, remoteMux *Mux)
		want int32
	}{
		{"reset here", func(l, _ *Stream, _ *Mux) { _ = l.Reset(); _ = l.Reset() }, 1},
		{"reset by the peer", func(_, r *Stream, _ *Mux) { _ = r.Reset() }, 1},
		{"connection lost", func(_, _ *Stream, m *Mux) { _ = m.Close() }, 1},
		{"normal close", func(l, r *Stream, _ *Mux) { _ = r.Close(); _ = l.Close() }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			a, b := New(c1, DefaultConfig()), New(c2, DefaultConfig())
			go func() { _ = a.Run() }()
			go func() { _ = b.Run() }()
			defer a.Close()
			defer b.Close()
			remote, err := b.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			f, err := proto.EncodeJSONPayload(proto.FrameStreamOpen, remote.ID(), proto.StreamOpen{Protocol: "http"})
			if err != nil {
				t.Fatal(err)
			}
			if err := b.GetFrameWriter().Write(f); err != nil {
				t.Fatal(err)
			}
			local, err := a.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			var n atomic.Int32
			ran := make(chan struct{}, 4)
			fn := func() { n.Add(1); ran <- struct{}{} }
			local.OnReset(fn)
			tc.end(local, remote, b)
			if tc.want == 0 {
				if n.Load() != 0 {
					t.Fatal("ran for a stream that ended normally")
				}
				return
			}
			select {
			case <-ran:
			case <-time.After(5 * time.Second):
				t.Fatal("did not run")
			}
			local.OnReset(fn) // too late: the stream is already reset
			if got := n.Load(); got != tc.want+1 {
				t.Errorf("ran %d times, want %d", got, tc.want+1)
			}
		})
	}
}
