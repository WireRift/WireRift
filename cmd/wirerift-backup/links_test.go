package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A link must not hide that a key or an archive lies inside the state directory.
func TestPathOutsideFollowsLinks(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(state, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, c := range []struct {
		source, output string
		ok             bool
	}{
		{state, filepath.Join(root, "backup.wrb"), true},
		{link, filepath.Join(root, "backup.wrb"), true},
		{state, filepath.Join(link, "backup.wrb"), false},
		{link, filepath.Join(state, "backup.wrb"), false},
	} {
		if err := ensurePathOutside(c.source, c.output, "output"); (err == nil) != c.ok {
			t.Errorf("source %s, output %s: err=%v, want ok=%v", c.source, c.output, err, c.ok)
		}
	}
}
