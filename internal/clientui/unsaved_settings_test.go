package clientui

import (
	"testing"

	"github.com/wirerift/wirerift/internal/client"
)

// Not being able to write the settings file must not block a connection that
// was not asked to be remembered.
func TestConnectWithoutRememberNeedsNoSettingsFile(t *testing.T) {
	m := NewManager(client.DefaultConfig(), NewSettings(t.TempDir()), nil) // a directory cannot be written as a file
	t.Cleanup(m.Disconnect)
	addr, _, release := gatedControl(t)
	release()
	if err := m.Connect(addr, "fixture", false); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if st := m.State(); st.State != StateConnected || st.Remembered {
		t.Errorf("state %v, remembered %v", st.State, st.Remembered)
	}
}
