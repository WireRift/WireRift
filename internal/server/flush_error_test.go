package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type flushFailureWriter struct {
	*httptest.ResponseRecorder
	failure error
}

func (w *flushFailureWriter) FlushError() error {
	if w.failure != nil {
		return w.failure
	}
	w.ResponseRecorder.Flush()
	return nil
}
func TestWriteResponseFlushErrors(t *testing.T) {
	run := func(failure error, wrapped bool, idle time.Duration) error {
		sink := &flushFailureWriter{httptest.NewRecorder(), failure}
		var w http.ResponseWriter = sink
		if wrapped {
			w = &inspectResponseWriter{ResponseWriter: newEdgeMetricWriter(w)}
		}
		r := &http.Response{StatusCode: 200, ContentLength: -1, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("abc"))}
		return writeResponseIdle(w, r, idle)
	}
	for _, wrapped := range []bool{false, true} {
		for _, idle := range []time.Duration{0, time.Second} {
			if e := run(nil, wrapped, idle); e != nil {
				t.Fatal("normal flush", e)
			}
			if e := run(io.ErrClosedPipe, wrapped, idle); !errors.Is(e, io.ErrClosedPipe) {
				t.Errorf("wrapped=%t idle=%v: lost flush error %v", wrapped, idle, e)
			}
		}
	}
}
