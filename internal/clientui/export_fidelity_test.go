package clientui

import (
	"encoding/json"
	"net/url"
	"os/exec"
	"strings"
	"testing"
)

// curlExportArgs evaluates the served export, then asks the shell to parse its
// arguments for `set`. It never executes curl or opens a network connection.
func curlExportArgs(t *testing.T, method, path, body string, headers map[string][]string) []string {
	t.Helper()
	runtimePath := ""
	for _, name := range []string{"node", "bun"} {
		if p, e := exec.LookPath(name); e == nil {
			runtimePath = p
			break
		}
	}
	sh, e := exec.LookPath("sh")
	if runtimePath == "" || e != nil {
		t.Skip("export fidelity check needs Node.js/Bun and a POSIX shell")
	}
	fixture := map[string]any{"method": method, "path": path, "local": "app.local:8080", "request": map[string]any{"headers": headers, "body": body}}
	data, e := json.Marshal(fixture)
	if e != nil {
		t.Fatal(e)
	}
	js := servedClientUIJS(t) + `;var fs=require('fs');process.stdout.write(curl(JSON.parse(fs.readFileSync(0,'utf8'))));`
	cmd := exec.Command(runtimePath, "-e", js)
	cmd.Stdin = strings.NewReader(string(data))
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("export fixture: %v: %s", e, out)
	}
	out, e = exec.Command(sh, "-c", `set -- `+string(out)+`; printf '%s\000' "$@"`).CombinedOutput()
	if e != nil {
		t.Fatalf("shell argument parsing: %v: %s", e, out)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

func curlHasOption(args []string, name, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name && args[i+1] == value {
			return true
		}
	}
	return false
}

func curlURL(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "http://") {
			return a
		}
	}
	return ""
}

func curlHasAsteriskTarget(args []string) bool {
	u, e := url.Parse(curlURL(args))
	return e == nil && u.Host == "app.local:8080" && u.Path == "/" && curlHasOption(args, "--request-target", "*")
}

func curlHasEmptyBodyFraming(args []string) bool {
	return curlHasOption(args, "--data-raw", "") || curlHasOption(args, "-H", "Content-Length: 0")
}

func TestExportCurlAsteriskTarget(t *testing.T) {
	a := curlExportArgs(t, "OPTIONS", "*", "", nil)
	if !curlHasAsteriskTarget(a) {
		t.Fatalf("asterisk target lost: %q", a)
	}
	for _, path := range []string{"/plain", "/%2A", "/?x=*"} {
		a := curlExportArgs(t, "OPTIONS", path, "", nil)
		if curlURL(a) != "http://app.local:8080"+path || curlHasOption(a, "--request-target", "*") {
			t.Fatalf("ordinary target %q changed: %q", path, a)
		}
	}
	t.Log("FIX VERIFIED")
}

func TestExportCurlExplicitEmptyBody(t *testing.T) {
	for _, key := range []string{"Content-Length", "content-length"} {
		a := curlExportArgs(t, "POST", "/", "", map[string][]string{key: {"0"}})
		if !curlHasEmptyBodyFraming(a) {
			t.Fatalf("explicit empty body framing lost: %q", a)
		}
		if !curlHasOption(a, "-H", "Content-Type:") {
			t.Fatalf("curl would invent Content-Type: %q", a)
		}
	}
	a := curlExportArgs(t, "POST", "/", "payload", nil)
	if !curlHasOption(a, "--data-raw", "payload") {
		t.Fatal("body lost", a)
	}
	a = curlExportArgs(t, "POST", "/", "", nil)
	if curlHasOption(a, "--data-raw", "") {
		t.Fatal("invented explicit body", a)
	}
	t.Log("FIX VERIFIED")
}

func TestExportCurlDefaultsAfterHopFiltering(t *testing.T) {
	for _, tc := range []struct{ name, value string }{{"Accept", "text/plain"}, {"User-Agent", "captured-agent"}} {
		a := curlExportArgs(t, "GET", "/", "", map[string][]string{"Connection": {tc.name}, tc.name: {tc.value}})
		if !curlHasOption(a, "-H", tc.name+":") || curlHasOption(a, "-H", tc.name+": "+tc.value) {
			t.Fatalf("nominated %s replaced by a curl default: %q", tc.name, a)
		}
	}
	a := curlExportArgs(t, "GET", "/", "", map[string][]string{"Accept": {"text/plain"}})
	if !curlHasOption(a, "-H", "Accept: text/plain") {
		t.Fatal("ordinary Accept lost", a)
	}
	a = curlExportArgs(t, "POST", "/", "body", map[string][]string{"Connection": {"Content-Type"}, "Content-Type": {"application/json"}})
	if !curlHasOption(a, "-H", "Content-Type:") {
		t.Fatal("nominated Content-Type replaced by default", a)
	}
	t.Log("FIX VERIFIED")
}
