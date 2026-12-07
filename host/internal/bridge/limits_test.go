package bridge

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// echoConn is a device.Conn that answers every request with {"ok":true}.
type echoConn struct{}

func (echoConn) RoundTrip(context.Context, []byte) ([]byte, error) { return []byte(`{"ok":true}`), nil }
func (echoConn) Close() error                                      { return nil }

func startTCPAcceptLoop(t *testing.T, b *bridge) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		b.acceptLoop(ctx, boundListener{Listener: l})
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		_ = l.Close()
		<-done
	})
	return l.Addr().String()
}

func exchange(t *testing.T, c net.Conn, req string) string {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(req + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

func TestPerIPCapRejectsExcessAndRecovers(t *testing.T) {
	b := &bridge{conn: echoConn{}, maxConns: 32, maxPerIP: 2}
	addr := startTCPAcceptLoop(t, b)

	var idle []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	// Prove both idle connections are registered before probing the cap.
	for _, c := range idle {
		if got := exchange(t, c, `{"ping":{}}`); got != `{"ok":true}` {
			t.Fatalf("got %q", got)
		}
	}

	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(extra).ReadString('\n')
	if err != nil || !strings.Contains(line, "too many connections") {
		t.Fatalf("got %q, %v; want immediate rejection", line, err)
	}

	// Releasing one idle connection frees its per-IP slot.
	_ = idle[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte(`{"ping":{}}` + "\n"))
		l, _ := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if strings.TrimSpace(l) == `{"ok":true}` {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot never freed; last reply %q", l)
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = idle[1].Close()
}

func TestIdleConnectionsDoNotStarveBeyondCap(t *testing.T) {
	// With the slot taken before Accept, a full bridge leaves the next client
	// in the kernel backlog (no reply, no rejection) until a slot frees up,
	// and serves it as soon as one does.
	b := &bridge{conn: echoConn{}, maxConns: 2}
	addr := startTCPAcceptLoop(t, b)

	var idle []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := exchange(t, c, `{"ping":{}}`); got != `{"ok":true}` {
			t.Fatalf("got %q", got)
		}
		idle = append(idle, c)
	}

	waiting, err := net.Dial("tcp", addr) // completes in the backlog
	if err != nil {
		t.Fatal(err)
	}
	defer waiting.Close()
	_, _ = waiting.Write([]byte(`{"ping":{}}` + "\n"))
	_ = waiting.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := bufio.NewReader(waiting).ReadString('\n'); err == nil {
		t.Fatal("served while all slots were held")
	}

	_ = idle[0].Close()
	_ = waiting.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(waiting).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != `{"ok":true}` {
		t.Fatalf("waiting client not served after slot freed: %q, %v", line, err)
	}
	_ = idle[1].Close()
}

func TestNextBackoff(t *testing.T) {
	d := time.Duration(0)
	var seen []time.Duration
	for range 12 {
		d = nextBackoff(d)
		seen = append(seen, d)
	}
	if seen[0] != acceptBackoffMin {
		t.Errorf("first backoff %v, want %v", seen[0], acceptBackoffMin)
	}
	if seen[len(seen)-1] != acceptBackoffMax {
		t.Errorf("final backoff %v, want %v", seen[len(seen)-1], acceptBackoffMax)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i] < seen[i-1] {
			t.Errorf("backoff decreased: %v", seen)
		}
	}
}

// failListener returns a persistent accept error, as on EMFILE.
type failListener struct {
	calls atomic.Int64
}

func (f *failListener) Accept() (net.Conn, error) {
	f.calls.Add(1)
	return nil, errors.New("accept: too many open files")
}
func (f *failListener) Close() error   { return nil }
func (f *failListener) Addr() net.Addr { return &net.UnixAddr{Name: "x", Net: "unix"} }

func TestAcceptErrorsBackOff(t *testing.T) {
	b := &bridge{conn: echoConn{}, maxConns: 4}
	fl := &failListener{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		b.acceptLoop(ctx, boundListener{Listener: fl})
		close(done)
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("acceptLoop did not stop on cancel")
	}
	// 5+10+20+40+80+160 ms: roughly 7 attempts fit in 300 ms; a busy loop
	// would make thousands.
	if n := fl.calls.Load(); n > 12 {
		t.Errorf("%d accept attempts in 300ms; backoff not applied", n)
	}
}
