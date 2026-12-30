package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A change that keeps size and time (coarse clocks, restored files) is noticed.
func TestFileStampSeesSameSizeChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	at := time.Now().Add(-time.Hour)
	write := func(s string) stamp {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		return fileStamp(path)
	}
	a, again, b := write("aaaa"), write("aaaa"), write("bbbb")
	if a != again || a == b {
		t.Errorf("same content equal=%v, other content equal=%v", a == again, a == b)
	}
}
