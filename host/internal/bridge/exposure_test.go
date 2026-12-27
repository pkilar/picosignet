package bridge

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countingConn records calls and either echoes or fails.
type countingConn struct {
	calls atomic.Int64
	err   error
}

func (c *countingConn) RoundTrip(context.Context, []byte) ([]byte, error) {
	c.calls.Add(1)
	if c.err != nil {
		return nil, c.err
	}
	return []byte(`{"ok":true}`), nil
}
func (c *countingConn) Close() error { return nil }

func dialLoop(t *testing.T, dev *countingConn) net.Conn {
	t.Helper()
	addr := startTCPAcceptLoop(t, &bridge{conn: dev, maxConns: 4})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func TestPartialLineIsNotForwarded(t *testing.T) {
	dev := &countingConn{}
	c := dialLoop(t, dev)
	if _, err := c.Write([]byte(`{"ping":{}}`)); err != nil { // no newline
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(c)
	if len(got) != 0 {
		t.Errorf("got reply %q for a partial line", got)
	}
	if n := dev.calls.Load(); n != 0 {
		t.Errorf("partial line reached the device (%d calls)", n)
	}
}

func TestCompleteLineStillForwarded(t *testing.T) {
	dev := &countingConn{}
	c := dialLoop(t, dev)
	if got := exchange(t, c, `{"ping":{}}`); got != `{"ok":true}` {
		t.Fatalf("got %q", got)
	}
}

func TestOversizeRequestGetsErrorLine(t *testing.T) {
	dev := &countingConn{}
	c := dialLoop(t, dev)
	go func() { _, _ = c.Write([]byte(strings.Repeat("a", maxRequest+4096))) }()
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("no error line before close: %v", err)
	}
	if want := `{"error":"request too large (max 262144 bytes)"}`; strings.TrimSpace(line) != want {
		t.Errorf("got %q, want %q", line, want)
	}
	if dev.calls.Load() != 0 {
		t.Error("oversize request reached the device")
	}
}

func TestSignerLineOverDeviceCapRejectedLocally(t *testing.T) {
	dev := &countingConn{}
	c := dialLoop(t, dev)
	big := `{"signSshKey":{"ssh_key":"` + strings.Repeat("A", maxDeviceLine) + `","key_id":"k","principals":["p"],"validity":"5m"}}`
	got := exchange(t, c, big)
	if want := `{"error":"request too large (max 16384 bytes)"}`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if dev.calls.Load() != 0 {
		t.Error("over-cap line reached the device")
	}
}

func TestDeviceErrorDetailNotLeaked(t *testing.T) {
	dev := &countingConn{err: errors.New("reading response: read /dev/ttyACM0: input/output error")}
	c := dialLoop(t, dev)
	got := exchange(t, c, `{"ping":{}}`)
	if got != `{"error":"device unavailable"}` {
		t.Errorf("got %q", got)
	}
	if strings.Contains(got, "ttyACM") {
		t.Errorf("leaked device path: %q", got)
	}
}
