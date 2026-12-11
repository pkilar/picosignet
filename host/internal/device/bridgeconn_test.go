package device

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serveOnce(t *testing.T, handler func(c net.Conn)) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "b.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handler(c)
			}()
		}
	}()
	return "unix:" + sock
}

func TestParseBridgeSpec(t *testing.T) {
	for _, spec := range []string{"unix:/run/x.sock", "tcp:127.0.0.1:7000"} {
		if _, _, err := ParseBridgeSpec(spec); err != nil {
			t.Errorf("%q: %v", spec, err)
		}
	}
	for _, spec := range []string{"", "unix:", "/run/x.sock", "vsock:5000", "tcp:nohostport"} {
		if _, _, err := ParseBridgeSpec(spec); err == nil {
			t.Errorf("%q: expected error", spec)
		}
	}
}

func TestBridgeRoundTrip(t *testing.T) {
	spec := serveOnce(t, func(c net.Conn) {
		line, _ := bufio.NewReader(c).ReadString('\n')
		_, _ = c.Write([]byte(`{"echo":` + strings.TrimSpace(line) + "}\n"))
	})
	b, err := DialBridge(spec, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // two requests: each dials afresh
		got, err := b.RoundTrip(context.Background(), []byte(`{"ping":{}}`))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != `{"echo":{"ping":{}}}` {
			t.Errorf("got %q", got)
		}
	}
}

func TestBridgeRoundTripTimeout(t *testing.T) {
	spec := serveOnce(t, func(c net.Conn) { time.Sleep(2 * time.Second) })
	b, _ := DialBridge(spec, 100*time.Millisecond)
	start := time.Now()
	if _, err := b.RoundTrip(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > time.Second {
		t.Errorf("deadline not honored: %v", time.Since(start))
	}
}

func TestBridgeRoundTripBoundsResponse(t *testing.T) {
	spec := serveOnce(t, func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		buf := []byte(strings.Repeat("a", 1024))
		for range 2 * maxLine / len(buf) {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	})
	b, _ := DialBridge(spec, time.Second)
	_, err := b.RoundTrip(context.Background(), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "maximum line length") {
		t.Errorf("got %v, want oversize error", err)
	}
}

func TestBridgeRoundTripDialFailure(t *testing.T) {
	b, _ := DialBridge("unix:"+filepath.Join(t.TempDir(), "none.sock"), time.Second)
	if _, err := b.RoundTrip(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("expected dial error")
	}
}

func TestRemoteBridge(t *testing.T) {
	for spec, want := range map[string]bool{
		"unix:/run/picosignet/mgmt.sock": false,
		"tcp:127.0.0.1:7000":             false,
		"tcp:[::1]:7000":                 false,
		"tcp:localhost:7000":             false,
		"tcp::7000":                      false,
		"tcp:192.0.2.10:7000":            true,
		"tcp:hsm.example.net:7000":       true,
		"bogus":                          false,
	} {
		if got := RemoteBridge(spec); got != want {
			t.Errorf("RemoteBridge(%q) = %v, want %v", spec, got, want)
		}
	}
}
