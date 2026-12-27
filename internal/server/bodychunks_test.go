package server

import (
	"bytes"
	"errors"
	"io"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"testing/iotest"
)

func testBody(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i ^ i>>8 ^ i>>16) // differs between chunks
	}
	return p
}

func TestBodyChunksKeepTheBodyIntact(t *testing.T) {
	for _, size := range []int{0, 1, minBodyChunk - 1, minBodyChunk, minBodyChunk + 1, maxBodyChunk - 1, maxBodyChunk, maxBodyChunk + 1, 2 * maxBodyChunk, 3*maxBodyChunk + 7} {
		want := testBody(size)
		for name, r := range map[string]io.Reader{
			"whole":         bytes.NewReader(want),
			"half reads":    iotest.HalfReader(bytes.NewReader(want)),
			"data with EOF": iotest.DataErrReader(bytes.NewReader(want)),
		} {
			b, err := readBodyChunks(r)
			if err != nil || b.len() != size {
				t.Fatalf("%s, %d bytes: len = %d, err = %v", name, size, b.len(), err)
			}
			var out bytes.Buffer
			written := 0
			if err := b.writeTo(&out, func(n int) { written += n }); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), want) || written != size || len(b.chunks) != 0 {
				t.Errorf("%s, %d bytes: got %d, reported %d, %d chunks left", name, size, out.Len(), written, len(b.chunks))
			}
		}
	}
}

// failAfter accepts n bytes and then fails.
type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n -= len(p); f.n < 0 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestBodyChunksErrors(t *testing.T) {
	boom := errors.New("boom")
	if _, err := readBodyChunks(io.MultiReader(bytes.NewReader(testBody(300<<10)), iotest.ErrReader(boom))); !errors.Is(err, boom) {
		t.Errorf("read error in the middle of a body = %v, want boom", err)
	}

	b, err := readBodyChunks(bytes.NewReader(testBody(300 << 10)))
	if err != nil {
		t.Fatal(err)
	}
	written := 0
	err = b.writeTo(&failAfter{n: 200 << 10}, func(n int) { written += n })
	if !errors.Is(err, io.ErrClosedPipe) || written == 0 || written > 200<<10 || len(b.chunks) != 0 {
		t.Errorf("failed write: err = %v, reported %d, %d chunks left", err, written, len(b.chunks))
	}
}

func TestSerializeRequestBodyLimitIsExact(t *testing.T) {
	data := make([]byte, maxRequestBodySize+1)
	s := New(DefaultConfig(), nil)
	// Hide the length: the framing must come from what was read.
	r := httptest.NewRequest("POST", "http://a.wirerift.com/", io.MultiReader(bytes.NewReader(data[:maxRequestBodySize])))
	head, body, err := s.serializeRequestParts(r)
	if err != nil || body.len() != maxRequestBodySize || !strings.Contains(string(head), "Content-Length: 33554432\r\n") {
		t.Fatalf("a body of exactly the limit: len = %d, err = %v", body.len(), err)
	}
	body.free()
	r = httptest.NewRequest("POST", "http://a.wirerift.com/", bytes.NewReader(data))
	if _, _, err := s.serializeRequestParts(r); !errors.Is(err, ErrRequestTooLarge) {
		t.Errorf("one byte over the limit: err = %v, want ErrRequestTooLarge", err)
	}
}

// The budget counts a buffered body once, so it must be in memory once.
func TestBufferedBodyIsHeldOnce(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	const size = 16 << 20
	r := httptest.NewRequest("POST", "http://a.wirerift.com/", bytes.NewReader(make([]byte, size)))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, body, err := New(DefaultConfig(), nil).serializeRequestParts(r)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > size*5/4 {
		t.Errorf("buffering %d bytes allocated %d", size, got)
	}
	body.free()
}
