package clientui

import (
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"github.com/wirerift/wirerift/internal/client"
	"github.com/wirerift/wirerift/internal/proto"
)

func gatedControl(t *testing.T) (string, <-chan struct{}, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	var mu sync.Mutex
	var active net.Conn
	t.Cleanup(func() {
		ln.Close()
		open()
		mu.Lock()
		if active != nil {
			active.Close()
		}
		mu.Unlock()
	})
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		mu.Lock()
		active = c
		mu.Unlock()
		defer c.Close()
		if e = proto.ReadMagic(c); e != nil {
			return
		}
		if _, e = proto.ReadFrame(c); e != nil {
			return
		}
		close(entered)
		<-release
		f, _ := proto.EncodeJSONPayload(proto.FrameAuthRes, 0, proto.AuthResponse{OK: true, SessionID: "fixture"})
		if e = proto.NewFrameWriter(c).Write(f); e != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
	}()
	return ln.Addr().String(), entered, open
}

func connectionResult(t *testing.T, mode int) (bool, bool) {
	t.Helper()
	normal := NewManager(client.DefaultConfig(), NewSettings(filepath.Join(t.TempDir(), "ui.json")), nil)
	t.Cleanup(normal.Disconnect)
	addr, _, release := gatedControl(t)
	release()
	if e := normal.Connect(addr, "fixture", true); e != nil {
		t.Fatal("normal connect", e)
	}
	control := normal.State().Remembered
	normal.Disconnect()
	if mode == 83 {
		m := NewManager(client.DefaultConfig(), nil, nil)
		t.Cleanup(m.Disconnect)
		addr, entered, release := gatedControl(t)
		done := make(chan error, 1)
		go func() { done <- m.Connect(addr, "fixture", false) }()
		<-entered
		m.Disconnect()
		release()
		e := <-done
		return control, m.State().State == StateDisconnected && e != nil
	}
	settings := NewSettings(t.TempDir())
	m := NewManager(client.DefaultConfig(), settings, nil)
	t.Cleanup(m.Disconnect)
	addr, _, release = gatedControl(t)
	release()
	e := m.Connect(addr, "fixture", true)
	return control, e != nil && !m.State().Remembered
}

func TestDisconnectCancelsPendingConnect(t *testing.T) {
	if control, actual := connectionResult(t, 83); !control || !actual {
		t.Fatalf("pending connect survived disconnect: %v %v", control, actual)
	}
}
func TestConnectReportsSettingsFailure(t *testing.T) {
	if control, actual := connectionResult(t, 84); !control || !actual {
		t.Fatalf("settings save failure reported as remembered: %v %v", control, actual)
	}
}
