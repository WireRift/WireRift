package clientui

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadJSONTakesExactlyOneValue(t *testing.T) {
	for body, want := range map[string]bool{
		`{"name":"a"}`:             true,
		"{\"name\":\"a\"}\n ":      true,
		`{"name":"a"}{"name":"b"}`: false,
		`{"name":"a"} trailing`:    false,
	} {
		rec := httptest.NewRecorder()
		var v struct{ Name string }
		if got := readJSON(rec, httptest.NewRequest("POST", "/", strings.NewReader(body)), &v); got != want {
			t.Errorf("readJSON(%q) = %v, want %v", body, got, want)
		}
	}
}
