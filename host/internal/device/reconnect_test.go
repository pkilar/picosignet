package device

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A device that never stops sending must not hold reconnect (and with it the
// exchange lock) forever, and Close must stay responsive meanwhile.
func TestReconnectGivesUpOnADeviceThatKeepsSending(t *testing.T) {
	noisy := func(string) (linkPort, error) {
		return &fakePort{readHook: func(b []byte) (int, error) {
			time.Sleep(time.Millisecond)
			b[0] = 'x'
			return 1, nil
		}}, nil
	}
	s := newFakeSerial(t, &fakePort{}, time.Second)
	s.open = noisy
	s.poisoned = true

	done := make(chan error, 1)
	go func() {
		_, err := s.RoundTrip(context.Background(), []byte("ping"))
		done <- err
	}()

	// Close does not queue behind the drain.
	time.Sleep(50 * time.Millisecond)
	closed := make(chan struct{})
	go func() { _ = s.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close blocked behind a draining reconnect")
	}

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "recovering serial link") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(drainMax + 2*time.Second):
		t.Fatal("reconnect never gave up")
	}
	if !s.poisoned {
		t.Error("link trusted again after a failed reconnect")
	}
}
