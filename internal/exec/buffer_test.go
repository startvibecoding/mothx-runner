package exec

import (
	"bytes"
	"strings"
	"testing"
)

func TestOutputPage(t *testing.T) {
	buffer := newLimitedBuffer(10)
	_, _ = buffer.Write([]byte("01234567"))
	page, err := buffer.page(3, 6)
	if err != nil || string(page.Data) != "34567" || page.Next != 8 || page.More || page.Dropped != 0 {
		t.Fatalf("initial page: %+v %v", page, err)
	}
	_, _ = buffer.Write([]byte("89abc"))
	_, _ = buffer.Write([]byte("de"))
	if string(page.Data) != "34567" {
		t.Fatal("a prior page changed")
	}
	for _, test := range []struct {
		cursor, next, dropped int64
		data                  string
	}{
		{0, 4, 0, "0123"}, {4, 5, 0, "4"}, {5, 14, 5, "abcd"},
		{8, 14, 2, "abcd"}, {12, 15, 0, "cde"}, {15, 15, 0, ""},
	} {
		got, err := buffer.page(test.cursor, 4)
		if err != nil || string(got.Data) != test.data || got.Next != test.next || got.Dropped != test.dropped || got.More != (test.next < 15) {
			t.Errorf("page %+v: %+v %v", test, got, err)
		}
	}
	for _, cursor := range []int64{-1, 16} {
		if _, err := buffer.page(cursor, 1); err == nil {
			t.Fatalf("accepted cursor %d", cursor)
		}
	}
}

func TestLimitedBufferKeepsSmallOutput(t *testing.T) {
	b := newLimitedBuffer(64)
	if _, err := b.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := string(b.Bytes()); got != "hello" {
		t.Fatalf("Bytes = %q, want %q", got, "hello")
	}
	if b.Dropped() != 0 || b.Truncated() {
		t.Fatalf("small output must not be truncated (dropped=%d)", b.Dropped())
	}
	if b.Written() != 5 {
		t.Fatalf("Written = %d, want 5", b.Written())
	}
}

func TestLimitedBufferKeepsHeadAndTailInOrder(t *testing.T) {
	b := newLimitedBuffer(10) // head 5, tail 5
	if _, err := b.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("abcdefghij")); err != nil {
		t.Fatal(err)
	}

	got := string(b.Bytes())
	if got != "01234fghij" {
		t.Fatalf("Bytes = %q, want head+tail %q", got, "01234fghij")
	}
	if b.Written() != 20 {
		t.Fatalf("Written = %d, want 20", b.Written())
	}
	if b.Dropped() != 10 {
		t.Fatalf("Dropped = %d, want 10", b.Dropped())
	}
	if !b.Truncated() {
		t.Fatal("Truncated must report true")
	}
}

func TestLimitedBufferHandlesChunkLargerThanTail(t *testing.T) {
	b := newLimitedBuffer(8) // head 4, tail 4
	if _, err := b.Write([]byte("0123456789ABCDEF")); err != nil {
		t.Fatal(err)
	}
	got := string(b.Bytes())
	if got != "0123CDEF" {
		t.Fatalf("Bytes = %q, want %q", got, "0123CDEF")
	}
	if b.Dropped() != 8 {
		t.Fatalf("Dropped = %d, want 8", b.Dropped())
	}
}

func TestLimitedBufferManySmallWrites(t *testing.T) {
	b := newLimitedBuffer(6) // head 3, tail 3
	for _, chunk := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		if _, err := b.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if got := string(b.Bytes()); got != "abcefg" {
		t.Fatalf("Bytes = %q, want %q", got, "abcefg")
	}
}

func TestLimitedBufferNeverExceedsCap(t *testing.T) {
	b := newLimitedBuffer(32)
	chunk := bytes.Repeat([]byte("x"), 1000)
	for i := 0; i < 10; i++ {
		if _, err := b.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.Bytes()) > 32 {
		t.Fatalf("retained %d bytes, want at most 32", len(b.Bytes()))
	}
	if !strings.HasPrefix(string(b.Bytes()), "xxx") {
		t.Fatal("head must be retained")
	}
}
