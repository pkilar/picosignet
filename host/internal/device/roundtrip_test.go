package device

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePort is an in-memory linkPort. readHook, when set, replaces the default
// queue-backed Read so tests can drip, flood or block.
type fakePort struct {
	mu       sync.Mutex
	in       []byte
	onWrite  func(f *fakePort, b []byte)
	readHook func(b []byte) (int, error)
	resets   int
	closed   bool
	read     int // total bytes handed to the reader
}

func (f *fakePort) Read(b []byte) (int, error) {
	if f.readHook != nil {
		n, err := f.readHook(b)
		f.mu.Lock()
		f.read += n
		f.mu.Unlock()
		return n, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.in) == 0 {
		return 0, nil // serial lib's read-timeout signal
	}
	n := copy(b, f.in)
	f.in = f.in[n:]
	return n, nil
}

func (f *fakePort) Write(b []byte) (int, error) {
	if f.onWrite != nil {
		f.onWrite(f, b)
	}
	return len(b), nil
}

func (f *fakePort) Close() error                       { f.mu.Lock(); f.closed = true; f.mu.Unlock(); return nil }
func (f *fakePort) SetReadTimeout(time.Duration) error { return nil }
func (f *fakePort) ResetInputBuffer() error {
	f.mu.Lock()
	f.in = nil
	f.resets++
	f.mu.Unlock()
	return nil
}

func (f *fakePort) feed(b string) { f.mu.Lock(); f.in = append(f.in, b...); f.mu.Unlock() }

func newFakeSerial(t *testing.T, f *fakePort, timeout time.Duration) *Serial {
	t.Helper()
	prev := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prev) })
	return newSerial(f, "fake", timeout, func(string) (linkPort, error) { return &fakePort{}, nil })
}

func TestRoundTripOK(t *testing.T) {
	f := &fakePort{onWrite: func(f *fakePort, b []byte) { f.feed("pong\n") }}
	s := newFakeSerial(t, f, time.Second)
	got, err := s.RoundTrip(context.Background(), []byte("ping"))
	if err != nil || string(got) != "pong" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestRoundTripBoundedRead(t *testing.T) {
	f := &fakePort{}
	f.readHook = func(b []byte) (int, error) {
		for i := range b {
			b[i] = 'a'
		}
		return len(b), nil // endless stream, never a newline
	}
	s := newFakeSerial(t, f, 5*time.Second)
	_, err := s.RoundTrip(context.Background(), []byte("x"))
	if err == nil || errors.Is(err, ErrReplyTooLarge) || !strings.Contains(err.Error(), "no end of line") {
		t.Fatalf("err = %v", err)
	}
	if !s.poisoned {
		t.Error("link not poisoned")
	}
	if f.read > maxDiscard+2*4096 {
		t.Errorf("read %d bytes, want roughly <= %d", f.read, maxDiscard)
	}
}

func TestRoundTripOverallDeadline(t *testing.T) {
	drip := func(b []byte) (int, error) {
		time.Sleep(20 * time.Millisecond)
		b[0] = 'a'
		return 1, nil
	}
	t.Run("configured timeout", func(t *testing.T) {
		f := &fakePort{readHook: drip}
		s := newFakeSerial(t, f, 150*time.Millisecond)
		start := time.Now()
		_, err := s.RoundTrip(context.Background(), []byte("x"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Errorf("took %v", el)
		}
		if !s.poisoned {
			t.Error("link not poisoned")
		}
	})
	t.Run("tighter ctx deadline", func(t *testing.T) {
		f := &fakePort{readHook: drip}
		s := newFakeSerial(t, f, 30*time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := s.RoundTrip(ctx, []byte("x"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Errorf("took %v", el)
		}
	})
}

func TestRoundTripDiscardsStaleInput(t *testing.T) {
	f := &fakePort{onWrite: func(f *fakePort, b []byte) { f.feed("real\n") }}
	f.feed("unsolicited\n")
	s := newFakeSerial(t, f, time.Second)
	got, err := s.RoundTrip(context.Background(), []byte("x"))
	if err != nil || !bytes.Equal(got, []byte("real")) {
		t.Fatalf("got %q, %v", got, err)
	}
	if f.resets == 0 {
		t.Error("input buffer was not reset before writing")
	}
}

func TestRoundTripExtraDataIsDesync(t *testing.T) {
	f := &fakePort{onWrite: func(f *fakePort, b []byte) { f.feed("one\ntwo\n") }}
	s := newFakeSerial(t, f, time.Second)
	got, err := s.RoundTrip(context.Background(), []byte("x"))
	if err == nil || got != nil {
		t.Fatalf("got %q, %v; want error", got, err)
	}
	if !s.poisoned {
		t.Error("link not poisoned")
	}
	// The next call must reconnect and recover.
	s.open = func(string) (linkPort, error) {
		return &fakePort{onWrite: answering("aa", "ok")}, nil
	}
	got, err = s.RoundTrip(context.Background(), []byte("x"))
	if err != nil || string(got) != "ok" {
		t.Fatalf("after reconnect: %q, %v", got, err)
	}
}

func TestRoundTripContextAwareLock(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	f := &fakePort{}
	f.readHook = func(b []byte) (int, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return 0, nil
	}
	s := newFakeSerial(t, f, 5*time.Second)

	done := make(chan error, 1)
	go func() { _, err := s.RoundTrip(context.Background(), []byte("x")); done <- err }()
	<-started // first exchange now holds the lock

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.RoundTrip(ctx, []byte("y")); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline waiter: err = %v", err)
	}
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := s.RoundTrip(cctx, []byte("y")); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled waiter: err = %v", err)
	}

	// Close must not need the exchange lock.
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	close(release)
	if err := <-done; err == nil {
		t.Error("blocked exchange should have failed once the port was released")
	}
}
