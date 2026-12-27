package bridge

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// runBridge starts Run with specs and waits until every socket in wait exists.
func runBridge(t *testing.T, conn *recordingConn, opts Options, wait ...string) {
	t.Helper()
	quietLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, conn, opts) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	for _, s := range wait {
		waitForSocket(t, s)
	}
}

const mgmtRefused = `{"error":"management commands are not permitted over the network"}`

// Only an exact trailing "+mgmt" enables management, and only one is taken off.
func TestSplitMgmtSuffix(t *testing.T) {
	for _, tc := range []struct {
		spec, raw string
		mgmt      bool
	}{
		{"unix:/x+mgmt", "unix:/x", true},
		{"unix:/x+mgmt+mgmt", "unix:/x+mgmt", true},
		{"tcp::5000+mgmt", "tcp::5000", true},
		{"+mgmt", "", true},
		{"", "", false},
		{"unix:/x+MGMT", "unix:/x+MGMT", false},
		{"unix:/x+mgmt ", "unix:/x+mgmt ", false},
		{"unix:/x+mgmtx", "unix:/x+mgmtx", false},
		{"unix:/x+mgmt/y", "unix:/x+mgmt/y", false},
		{"unix:/x mgmt", "unix:/x mgmt", false},
	} {
		if raw, mgmt := splitMgmtSuffix(tc.spec); raw != tc.raw || mgmt != tc.mgmt {
			t.Errorf("splitMgmtSuffix(%q) = %q, %t; want %q, %t", tc.spec, raw, mgmt, tc.raw, tc.mgmt)
		}
	}
}

// A spec that cannot be understood stops the bridge; it does not fall back to
// another address, and listeners opened before it are closed again.
func TestMalformedListenSpecFailsStartup(t *testing.T) {
	for _, spec := range []string{
		"", "+mgmt", "+mgmt+mgmt", "unix", "unix+mgmt", "UNIX:/x", " unix:/x", "bogus:1+mgmt",
		"vsock:", "vsock:abc", "vsock:abc+mgmt", "tcp:127.0.0.1", "tcp:127.0.0.1:65536+mgmt",
	} {
		t.Run(spec, func(t *testing.T) {
			quietLog(t)
			good := newSockPath(t)
			dev := &recordingConn{}
			// Cancelled up front, so a spec wrongly accepted ends Run at once.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := Run(ctx, dev, Options{Listen: []string{"unix:" + good, spec}}); err == nil {
				t.Fatalf("Run accepted %q", spec)
			}
			if c, err := net.Dial("unix", good); err == nil {
				_ = c.Close()
				t.Error("an earlier listener was left open")
			}
			if got := dev.requests(); len(got) != 0 {
				t.Errorf("device got %q although startup failed", got)
			}
		})
	}
}

// A doubled suffix names a socket ending in "+mgmt", and a wrong-case one is
// part of the name without granting management.
func TestMgmtSuffixInSocketName(t *testing.T) {
	dir := t.TempDir()
	doubled := filepath.Join(dir, "a+mgmt")
	upper := filepath.Join(dir, "b+MGMT")
	runBridge(t, &recordingConn{}, Options{Listen: []string{"unix:" + doubled + "+mgmt", "unix:" + upper}}, doubled, upper)

	const status = `{"hsm":{"status":{}}}`
	if got := string(dialAndExchange(t, doubled, []byte(status))); got != `{"ok":true}` {
		t.Errorf("doubled suffix: got %s", got)
	}
	if got := string(dialAndExchange(t, upper, []byte(status))); got != mgmtRefused {
		t.Errorf("+MGMT: got %s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "a")); err == nil {
		t.Error("both suffixes were stripped from the socket name")
	}
}

// --allow-remote-mgmt applies to all listeners, and management lines then go
// to the device as the client wrote them.
func TestAllowRemoteMgmtAppliesToEveryListener(t *testing.T) {
	a, b := newSockPath(t), newSockPath(t)
	dev := &recordingConn{}
	runBridge(t, dev, Options{Listen: []string{"unix:" + a, "unix:" + b}, AllowRemoteMgmt: true}, a, b)

	const line = `{ "hsm" : {"status":{}} }`
	for _, sock := range []string{a, b} {
		if got := string(dialAndExchange(t, sock, []byte(line))); got != `{"ok":true}` {
			t.Errorf("%s: got %s", sock, got)
		}
	}
	got := dev.requests()
	if len(got) != 4 || got[2] != line || got[3] != line { // after the time sync and status check
		t.Errorf("device got %q", got)
	}
}

func TestRunWarnsWhenBootedWithTheRecoveryStrap(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		var logged bytes.Buffer
		prev := log.Writer()
		log.SetOutput(&logged)
		dev := &recordingConn{reply: func(_ context.Context, req []byte) ([]byte, error) {
			if bytes.Contains(req, []byte(`"status"`)) {
				return fmt.Appendf(nil, `{"hsm":{"status":{"physicalRecovery":%t}}}`, recovery), nil
			}
			return []byte(`{"hsm":{"setTime":{"ok":true}}}`), nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := Run(ctx, dev, Options{Listen: []string{"unix:" + newSockPath(t)}})
		log.SetOutput(prev)
		if err != nil {
			t.Fatalf("recovery=%t: the bridge stopped: %v", recovery, err)
		}
		if got := dev.requests(); len(got) != 2 || got[1] != `{"hsm":{"status":{}}}` {
			t.Errorf("device got %q, want the time sync and then one status request", got)
		}
		if warned := strings.Contains(logged.String(), "recovery strap"); warned != recovery {
			t.Errorf("recovery=%t: log %q", recovery, logged.String())
		}
	}
}

// deadlineConn records whether a request came with a deadline.
type deadlineConn struct {
	recordingConn
	bounded atomic.Bool
}

func (c *deadlineConn) RoundTrip(ctx context.Context, req []byte) ([]byte, error) {
	if _, ok := ctx.Deadline(); ok {
		c.bounded.Store(true)
	}
	return c.recordingConn.RoundTrip(ctx, req)
}

// A deadline on the bridge's own requests would be used up in the queue for the
// link, and an exchange cut off by it relocks a production device.
func TestOwnRequestsCarryNoDeadline(t *testing.T) {
	quietLog(t)
	dev := &deadlineConn{}
	b := &bridge{conn: dev}
	b.syncTime(context.Background())
	b.checkRecovery(context.Background())
	if len(dev.requests()) != 2 || dev.bounded.Load() {
		t.Errorf("requests %q, with a deadline: %t", dev.requests(), dev.bounded.Load())
	}
}

// runToExit runs the bridge with a context already cancelled and returns what
// it logged.
func runToExit(t *testing.T, opts Options) (string, error) {
	t.Helper()
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(prev)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Run(ctx, &recordingConn{}, opts)
	return logged.String(), err
}

// --allow-remote-mgmt permits what +mgmt permits, so it is warned about alike.
func TestAllowRemoteMgmtIsWarnedAbout(t *testing.T) {
	for _, tc := range []struct {
		spec  string
		allow bool
		want  bool
	}{
		{"tcp:0.0.0.0:0", true, true},
		{"tcp::0", true, true},
		{"tcp:0.0.0.0:0+mgmt", true, true},
		{"tcp:0.0.0.0:0+mgmt", false, true},
		{"tcp:0.0.0.0:0", false, false},
		{"tcp:127.0.0.1:0", true, false},
	} {
		logged, err := runToExit(t, Options{Listen: []string{tc.spec}, AllowRemoteMgmt: tc.allow})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(logged, "allows management commands:"); got != tc.want {
			t.Errorf("%s, allow=%t: warned=%t\n%s", tc.spec, tc.allow, got, logged)
		}
	}
}

// An abstract socket has no permissions: management is refused on it, whichever
// option asks, and signing over it is warned about.
func TestAbstractSocketWithManagementIsRefusedOrWarned(t *testing.T) {
	for _, tc := range []struct {
		spec    string
		allow   bool
		refused bool
	}{
		{spec: "unix:", refused: true},
		{spec: "unix:+mgmt", refused: true},
		{spec: "unix:", allow: true, refused: true},
		{spec: "unix:@picosignet-test+mgmt", refused: true},
		{spec: "unix:@picosignet-test", allow: true, refused: true},
		{spec: "unix:@+mgmt", refused: true},
		{spec: "unix:\x00picosignet-test+mgmt", refused: true},
		{spec: "unix:@picosignet-test"},
		{spec: "unix:@picosignet-test+MGMT"},
	} {
		logged, err := runToExit(t, Options{Listen: []string{tc.spec}, AllowRemoteMgmt: tc.allow})
		switch {
		case tc.refused && err == nil:
			t.Errorf("%q, allow=%t: accepted\n%s", tc.spec, tc.allow, logged)
		case !tc.refused && (err != nil || !strings.Contains(logged, "WARNING: unix:") || !strings.Contains(logged, "abstract socket")):
			t.Errorf("%q: %v, want it served with a warning\n%s", tc.spec, err, logged)
		}
	}
}

// Specs that would bind something other than what they say.
func TestLaxListenSpecsAreRefused(t *testing.T) {
	for _, spec := range []string{
		"tcp:", "tcp:+mgmt", "tcp::", "tcp:127.0.0.1:",
		"vsock:5000junk", "vsock:5000 ", "vsock: 5000", "vsock:+5000", "vsock:-1", "vsock:0x1388",
		"vsock:5000,6000", "vsock:4294967295", "vsock:4294967296",
	} {
		if _, err := runToExit(t, Options{Listen: []string{spec}}); err == nil {
			t.Errorf("%q accepted", spec)
		}
	}
}

// Ordinary specs are still served, a relative socket path among them.
func TestOrdinaryListenSpecsAreServed(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, spec := range []string{"tcp:127.0.0.1:0", "tcp:[::1]:0", "tcp:localhost:0+mgmt", "unix:relative.sock", "unix:other.sock+mgmt"} {
		if _, err := runToExit(t, Options{Listen: []string{spec}}); err != nil {
			t.Errorf("%q: %v", spec, err)
		}
	}
}
