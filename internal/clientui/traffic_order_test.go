package clientui

import (
	"testing"

	"github.com/wirerift/wirerift/internal/client"
)

func TestTrafficCompletionOrder(t *testing.T) {
	m := NewManager(client.DefaultConfig(), nil, nil)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		slow := client.Exchange{ID: 1, Path: "/slow"}
		close(started)
		<-release
		m.record(slow)
	}()
	<-started
	m.record(client.Exchange{ID: 2, Path: "/fast"})
	_, last := m.Traffic(0)
	close(release)
	<-done
	rows, next := m.Traffic(last)
	if next <= last || len(rows) != 1 || rows[0].Path != "/slow" {
		t.Errorf("poll after %d returned %v, cursor %d", last, rows, next)
	}
}

func TestTrafficAcrossClients(t *testing.T) {
	m := NewManager(client.DefaultConfig(), nil, nil)
	m.record(client.Exchange{ID: 1, Path: "/first"})
	m.Disconnect()
	m.record(client.Exchange{ID: 1, Path: "/second"})
	rows, _ := m.Traffic(0)
	if len(rows) != 2 {
		t.Fatalf("got %d rows", len(rows))
	}
	for _, row := range rows {
		if detail, ok := m.Detail(row.ID); !ok || detail.Path != row.Path {
			t.Errorf("row %q resolved to %q", row.Path, detail.Path)
		}
	}
}
