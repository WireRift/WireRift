package server

import (
	"io"
	"slices"
	"sync"
)

const (
	minBodyChunk = 512
	maxBodyChunk = 64 * 1024
)

// bodyChunkPool reuses full-size chunks, so a run of uploads does not leave a
// body's worth of garbage behind each time.
var bodyChunkPool = sync.Pool{New: func() any { return new([maxBodyChunk]byte) }}

// bodyChunks is a request body buffered in pieces. It is never joined into one
// slice: that would hold the body in memory twice while the budget counts it
// once.
type bodyChunks struct {
	chunks [][]byte
	size   int
}

// readBodyChunks buffers r until EOF. The first chunks are small and grow with
// the data that has arrived, so a visitor that sends little costs little,
// whatever length it declared.
func readBodyChunks(r io.Reader) (*bodyChunks, error) {
	b := &bodyChunks{}
	for {
		chunk := newBodyChunk(b.size)
		n := 0
		var err error
		for n < len(chunk) && err == nil {
			var m int
			m, err = r.Read(chunk[n:])
			n += m
		}
		if n > 0 {
			b.chunks = append(b.chunks, chunk[:n])
			b.size += n
		} else {
			freeBodyChunk(chunk)
		}
		if err == io.EOF {
			return b, nil
		}
		if err != nil {
			b.free()
			return nil, err
		}
	}
}

func newBodyChunk(have int) []byte {
	if have >= maxBodyChunk {
		return bodyChunkPool.Get().(*[maxBodyChunk]byte)[:]
	}
	return make([]byte, max(have, minBodyChunk))
}

func freeBodyChunk(chunk []byte) {
	if cap(chunk) == maxBodyChunk {
		bodyChunkPool.Put((*[maxBodyChunk]byte)(chunk[:maxBodyChunk]))
	}
}

// len returns the number of body bytes read; a nil body is empty.
func (b *bodyChunks) len() int {
	if b == nil {
		return 0
	}
	return b.size
}

// writeTo writes the body to w and frees each chunk once it is written, then
// reports its size to written. The body is empty afterwards, also on error.
// w must not keep the slices it is given.
func (b *bodyChunks) writeTo(w io.Writer, written func(n int)) error {
	if b == nil {
		return nil
	}
	defer b.free()
	for len(b.chunks) > 0 {
		chunk := b.chunks[0]
		if _, err := w.Write(chunk); err != nil {
			return err
		}
		b.chunks[0] = nil
		b.chunks = b.chunks[1:]
		freeBodyChunk(chunk)
		written(len(chunk))
	}
	return nil
}

// appendTo appends the body to p and frees it.
func (b *bodyChunks) appendTo(p []byte) []byte {
	if b == nil {
		return p
	}
	defer b.free()
	p = slices.Grow(p, b.size)
	for _, chunk := range b.chunks {
		p = append(p, chunk...)
	}
	return p
}

func (b *bodyChunks) free() {
	for _, chunk := range b.chunks {
		freeBodyChunk(chunk)
	}
	b.chunks = nil
	b.size = 0
}
