package server

import (
	"net/http/httptest"
	"testing"
)

func TestWantsHTMLAcceptQuality(t *testing.T) {
	for _, tc := range []struct {
		accept string
		want   bool
	}{
		{"text/html", true}, {"text/html;q=0", false}, {"application/json, text/html;q=0", false},
		{"text/html;q=0.5", true}, {"application/json; broken, text/html", true},
		{`text/html;profile="a,b";q=1`, true}, {`text/html;profile="a\",b";q=1`, true},
		{"text/html;q=invalid", false}, {"text/html;q=2", false}, {"application/json", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept", tc.accept)
		if got := wantsHTML(r); got != tc.want {
			t.Errorf("Accept %q: %v, want %v", tc.accept, got, tc.want)
		}
	}
}
