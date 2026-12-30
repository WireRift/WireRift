package main

import (
	"flag"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSeparatorKeepsDashedArgumentsPositional(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	verbose := fs.Bool("v", false, "")
	if err := fs.Parse(normalizeArgs([]string{"-v", "--", "-dir"})); err != nil {
		t.Fatal(err)
	}
	if !*verbose || fs.NArg() != 1 || fs.Arg(0) != "-dir" {
		t.Errorf("v=%v args=%q, want true and [-dir]", *verbose, fs.Args())
	}
}

func TestYAMLTopLevelKeyAfterTunnels(t *testing.T) {
	const list = "tunnels:\n- type: http\n  local_port: 8080\n"
	cfg, err := loadYAMLConfig([]byte(list+"\n# login\nserver: example.com:4443\ntoken: abc\n"), &ConfigFile{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "example.com:4443" || cfg.Token != "abc" || len(cfg.Tunnels) != 1 || cfg.Tunnels[0].LocalPort != 8080 {
		t.Errorf("loaded %+v", cfg)
	}
}

func TestYAMLQuotedValues(t *testing.T) {
	for in, want := range map[string]string{
		`"user:a\"b" # note`: `user:a"b`,
		`"a\\b"`:             `a\b`,
		`'user:it''s'`:       `user:it's`,
		`'a\b'`:              `a\b`,
		`"C:\dir"`:           `C:\dir`, // not a valid escape: taken as written
		`"open\"`:            `open\`,
		`""`:                 "",
	} {
		if got := stripYAMLValue(in); got != want {
			t.Errorf("stripYAMLValue(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestShowConfigFindsJSON(t *testing.T) {
	withTempDir(t, func() {
		if err := os.WriteFile("wirerift.json", []byte(`{"server":"from-json"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = w
		showConfig()
		os.Stdout = stdout
		w.Close()
		out, _ := io.ReadAll(r)
		r.Close()
		if !strings.Contains(string(out), "from-json") {
			t.Errorf("config show printed %q", out)
		}
	})
}

func TestDoListRefusesOversizedAnswer(t *testing.T) {
	srv := startMockListServer(t, "[]"+strings.Repeat(" ", 4<<20))
	defer srv.Close()
	assertErrContains(t, doList([]string{"wirerift", "list", "-server", "127.0.0.1:4040"}), "exceeds")
}

func TestDoListInvalidAddress(t *testing.T) {
	assertErrContains(t, doList([]string{"wirerift", "list", "-server", "bad host%zz"}), "invalid dashboard URL")
}

func TestYAMLCommentAfterTunnelsKey(t *testing.T) {
	cfg, err := loadYAMLConfig([]byte("tunnels: # mine\n  - type: http\n    local_port: 8080\n"), &ConfigFile{})
	if err != nil || len(cfg.Tunnels) != 1 {
		t.Errorf("%d tunnels, err=%v", len(cfg.Tunnels), err)
	}
}
