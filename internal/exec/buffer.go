package exec

import "sync"

// limitedBuffer captures a stream with a hard cap, keeping the head and the
// tail of the output.
//
// Truncating from the middle is deliberate: the beginning of a command's
// output says what it did, and the end says how it finished. Both matter for
// an agent that has to decide what to do next, while the middle of a long log
// is the least informative part.
type limitedBuffer struct {
	mu sync.Mutex

	max      int64
	headCap  int64
	tailCap  int64
	head     []byte
	tail     []byte
	tailPos  int
	tailLen  int
	written  int64
	overflow bool
}

func newLimitedBuffer(max int64) *limitedBuffer {
	if max < 2 {
		max = 2
	}
	headCap := max / 2
	tailCap := max - headCap
	return &limitedBuffer{
		max:     max,
		headCap: headCap,
		tailCap: tailCap,
		head:    make([]byte, 0, headCap),
		tail:    make([]byte, tailCap),
	}
}

// Write implements io.Writer. It never fails: dropping output is preferable
// to failing the command that produced it.
func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	total := len(p)
	b.written += int64(total)

	if int64(len(b.head)) < b.headCap {
		n := b.headCap - int64(len(b.head))
		if n > int64(len(p)) {
			n = int64(len(p))
		}
		b.head = append(b.head, p[:n]...)
		p = p[n:]
	}
	if len(p) == 0 {
		return total, nil
	}

	b.overflow = true
	if int64(len(p)) >= b.tailCap {
		// The chunk alone fills the tail: keep only its last bytes.
		copy(b.tail, p[int64(len(p))-b.tailCap:])
		b.tailPos = 0
		b.tailLen = int(b.tailCap)
		return total, nil
	}
	for _, c := range p {
		b.tail[b.tailPos] = c
		b.tailPos = (b.tailPos + 1) % len(b.tail)
		if b.tailLen < len(b.tail) {
			b.tailLen++
		}
	}
	return total, nil
}

// Bytes returns the retained output: the head followed by the tail in order.
func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	out := make([]byte, 0, len(b.head)+b.tailLen)
	out = append(out, b.head...)
	if b.tailLen < len(b.tail) {
		out = append(out, b.tail[:b.tailLen]...)
		return out
	}
	out = append(out, b.tail[b.tailPos:]...)
	out = append(out, b.tail[:b.tailPos]...)
	return out
}

// Written returns the number of bytes the stream produced.
func (b *limitedBuffer) Written() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.written
}

// Dropped returns the number of bytes that were not retained.
func (b *limitedBuffer) Dropped() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	retained := int64(len(b.head) + b.tailLen)
	if b.written <= retained {
		return 0
	}
	return b.written - retained
}

// Truncated reports whether any byte was dropped.
func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflow
}
