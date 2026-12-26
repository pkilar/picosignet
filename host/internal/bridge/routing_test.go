package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdlayher/vsock"
)

func quietLog(t *testing.T) {
	t.Helper()
	prev := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prev) })
}

// echoReply answers each request with the request itself, so a client can
// tell whose reply it holds.
func echoReply(req []byte) []byte {
	return append([]byte(`{"echo":`), append(bytes.Clone(req), '}')...)
}

// serveListener runs b's accept loop on l until the test ends.
func serveListener(t *testing.T, b *bridge, l net.Listener) {
	t.Helper()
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
}

func unixListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	sock := newSockPath(t)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	return l, sock
}

func dialUnix(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// All clients are inside the device at once before any is answered, then each
// pipelines more requests; every reply must be for the sender's own request.
func TestConcurrentClientsReceiveOnlyTheirOwnReplies(t *testing.T) {
	const clients, each = 24, 8
	var mu sync.Mutex
	waiting := 0
	allIn := make(chan struct{})
	dev := &recordingConn{reply: func(_ context.Context, req []byte) ([]byte, error) {
		if bytes.Contains(req, []byte(`-0"}`)) {
			mu.Lock()
			if waiting++; waiting == clients {
				close(allIn)
			}
			mu.Unlock()
			<-allIn
		}
		return echoReply(req), nil
	}}
	l, sock := unixListener(t)
	serveListener(t, &bridge{conn: dev, maxConns: clients}, l)

	var wg sync.WaitGroup
	for id := range clients {
		c := dialUnix(t, sock)
		wg.Go(func() {
			var all strings.Builder
			for n := range each {
				fmt.Fprintf(&all, "{\"signSshKey\":{\"key_id\":\"%d-%d\"}}\n", id, n)
			}
			if _, err := io.WriteString(c, all.String()); err != nil {
				t.Error(err)
				return
			}
			r := bufio.NewReader(c)
			for n := range each {
				got, err := r.ReadString('\n')
				want := fmt.Sprintf("{\"echo\":{\"signSshKey\":{\"key_id\":\"%d-%d\"}}}\n", id, n)
				if err != nil || got != want {
					t.Errorf("client %d got %q, %v; want %q", id, got, err, want)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestClientDisconnectMidExchangeDoesNotShiftReplies(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	dev := &recordingConn{reply: func(_ context.Context, req []byte) ([]byte, error) {
		if bytes.Contains(req, []byte("gone")) {
			close(entered)
			<-release
		}
		return echoReply(req), nil
	}}
	l, sock := unixListener(t)
	serveListener(t, &bridge{conn: dev, maxConns: 1}, l)

	a := dialUnix(t, sock)
	if _, err := io.WriteString(a, `{"signSshKey":{"key_id":"gone"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	<-entered
	_ = a.Close()
	b := dialUnix(t, sock)
	if _, err := io.WriteString(b, `{"signSshKey":{"key_id":"next"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	close(release)
	got, err := bufio.NewReader(b).ReadString('\n')
	if err != nil || got != `{"echo":{"signSshKey":{"key_id":"next"}}}`+"\n" {
		t.Fatalf("next client got %q, %v", got, err)
	}
}

// scriptedConn is a client connection that delivers input and then fails
// every read with end.
type scriptedConn struct {
	net.Conn // unused methods
	input    []byte
	end      error
	out      bytes.Buffer
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if len(c.input) == 0 {
		return 0, c.end
	}
	n := copy(p, c.input)
	c.input = c.input[n:]
	return n, nil
}
func (c *scriptedConn) Write(p []byte) (int, error)      { return c.out.Write(p) }
func (c *scriptedConn) Close() error                     { return nil }
func (c *scriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

// A line cut off by the read deadline or by the client hanging up is not a
// request, on signer and management connections alike.
func TestUnterminatedLineIsNeverForwarded(t *testing.T) {
	for name, end := range map[string]error{"read timeout": os.ErrDeadlineExceeded, "disconnect": io.EOF} {
		for _, mgmt := range []bool{false, true} {
			dev := &recordingConn{}
			c := &scriptedConn{input: []byte("{\"ping\":{}}\n{\"getEnclaveMetrics\":{}}"), end: end}
			(&bridge{conn: dev}).handleConn(context.Background(), c, mgmt)
			if got := dev.requests(); len(got) != 1 || got[0] != `{"ping":{}}` {
				t.Errorf("%s, mgmt=%t: device got %q, want only the terminated line", name, mgmt, got)
			}
			if got := c.out.String(); got != `{"ok":true}`+"\n" {
				t.Errorf("%s, mgmt=%t: client got %q", name, mgmt, got)
			}
		}
	}
}

// The connection's request cap counts the newline: one byte more ends the
// connection with an error and nothing reaches the device.
func TestConnectionRequestCapBoundary(t *testing.T) {
	line := func(n int) []byte {
		return []byte(`{"ping":{}}` + strings.Repeat(" ", n-len(`{"ping":{}}`)) + "\n")
	}
	for _, tc := range []struct {
		name      string
		n         int
		forwarded int
		reply     string
	}{
		{"at cap", maxRequest - 1, 1, `{"ok":true}`},
		{"over cap", maxRequest, 0, `{"error":"request too large (max 262144 bytes)"}`},
	} {
		dev := &recordingConn{}
		c := &scriptedConn{input: line(tc.n), end: io.EOF}
		(&bridge{conn: dev}).handleConn(context.Background(), c, false)
		if got := len(dev.requests()); got != tc.forwarded {
			t.Errorf("%s: %d device request(s), want %d", tc.name, got, tc.forwarded)
		}
		if got := c.out.String(); got != tc.reply+"\n" {
			t.Errorf("%s: client got %q", tc.name, got)
		}
	}
}

// chanListener hands the accept loop connections with whatever addresses a
// test needs.
type chanListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// connect opens a connection from remote and returns the first line it gets
// for a ping. The connection stays open until the test ends.
func (l *chanListener) connect(t *testing.T, remote net.Addr) string {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	l.conns <- addrConn{Conn: server, remote: remote}
	// A rejected connection is closed without reading, so the write may fail.
	go func() { _, _ = io.WriteString(client, `{"ping":{}}`+"\n") }()
	got, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatalf("from %v: %v", remote, err)
	}
	return strings.TrimSpace(got)
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, conns: make(chan net.Conn), closed: make(chan struct{})}
}

// The per-source cap counts whole addresses: ports do not matter, an
// IPv4-mapped address is its IPv4 self, and each IPv6 address (not each /64)
// has its own budget.
func TestPerIPCapKeysOnTheWholeAddress(t *testing.T) {
	l := newChanListener(&net.TCPAddr{})
	serveListener(t, &bridge{conn: &recordingConn{}, maxConns: 16, maxPerIP: 1}, l)
	for _, tc := range []struct {
		ip       string
		port     int
		admitted bool
	}{
		{"2001:db8::1", 1000, true},
		{"2001:db8::1", 1001, false},
		{"2001:db8::2", 1000, true},
		{"192.0.2.1", 1000, true},
		{"::ffff:192.0.2.1", 1001, false},
	} {
		got := l.connect(t, &net.TCPAddr{IP: net.ParseIP(tc.ip), Port: tc.port})
		if admitted := got == `{"ok":true}`; admitted != tc.admitted {
			t.Errorf("%s port %d: got %s, want admitted=%t", tc.ip, tc.port, got, tc.admitted)
		}
	}
}

// Every unix or vsock peer can share one address, so the per-source cap does
// not apply to those listeners.
func TestPerIPCapExemptsUnixAndVsockListeners(t *testing.T) {
	for name, addr := range map[string]net.Addr{
		"unix":  &net.UnixAddr{Name: "@", Net: "unix"},
		"vsock": &vsock.Addr{ContextID: 3, Port: 5000},
	} {
		t.Run(name, func(t *testing.T) {
			l := newChanListener(addr)
			serveListener(t, &bridge{conn: &recordingConn{}, maxConns: 8, maxPerIP: 1}, l)
			for range 3 {
				if got := l.connect(t, addr); got != `{"ok":true}` {
					t.Fatalf("got %s", got)
				}
			}
		})
	}
}

// The time sync is the one request the bridge makes on its own: setTime with
// the host's clock and nothing else.
func TestTimeSyncSendsOnlySetTimeFromTheHostClock(t *testing.T) {
	quietLog(t)
	dev := &recordingConn{}
	before := time.Now().Unix()
	(&bridge{conn: dev}).syncTime(context.Background())
	after := time.Now().Unix()

	got := dev.requests()
	if len(got) != 1 {
		t.Fatalf("device got %q", got)
	}
	var req struct {
		Hsm struct {
			SetTime struct {
				UnixSeconds int64 `json:"unixSeconds"`
			} `json:"setTime"`
		} `json:"hsm"`
	}
	if err := json.Unmarshal([]byte(got[0]), &req); err != nil {
		t.Fatal(err)
	}
	at := req.Hsm.SetTime.UnixSeconds
	if at < before || at > after {
		t.Errorf("unixSeconds = %d, want within [%d, %d]", at, before, after)
	}
	if want := fmt.Sprintf(`{"hsm":{"setTime":{"unixSeconds":%d}}}`, at); got[0] != want {
		t.Errorf("request = %s, want %s", got[0], want)
	}
}

// countingContext is a never-cancelled context that counts the AfterFunc
// registrations still held on it.
type countingContext struct {
	context.Context
	done chan struct{}
	mu   sync.Mutex
	live int
}

func (c *countingContext) Done() <-chan struct{} { return c.done }

func (c *countingContext) AfterFunc(func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.live++
	var once sync.Once
	return func() bool {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.live--
		})
		return true
	}
}

// ctx lives as long as the bridge, so whatever a connection registers on it
// must be gone when the connection is, however it ended.
func TestConnectionReleasesItsContextRegistration(t *testing.T) {
	quietLog(t)
	for name, tc := range map[string]struct {
		input    string
		end      error
		mgmt     bool
		lifetime time.Duration
	}{
		"nothing sent":    {end: io.EOF},
		"one request":     {input: "{\"ping\":{}}\n", end: io.EOF},
		"read timeout":    {end: os.ErrDeadlineExceeded},
		"refused line":    {input: "nonsense\n", end: io.EOF},
		"oversize line":   {input: strings.Repeat("a", maxRequest+1), end: io.EOF},
		"management":      {input: "{\"hsm\":{}}\n", end: io.EOF, mgmt: true},
		"with a lifetime": {input: "{\"ping\":{}}\n", end: io.EOF, lifetime: time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := &countingContext{Context: context.Background(), done: make(chan struct{})}
			b := &bridge{conn: &recordingConn{}, maxLifetime: tc.lifetime}
			for range 10 {
				b.handleConn(ctx, &scriptedConn{input: []byte(tc.input), end: tc.end}, tc.mgmt)
			}
			ctx.mu.Lock()
			defer ctx.mu.Unlock()
			if ctx.live != 0 {
				t.Errorf("%d registrations still held after their connections closed", ctx.live)
			}
		})
	}
}

// With a lifetime set, a client that keeps sending loses its slot anyway.
func TestConnectionLifetimeClosesABusyClient(t *testing.T) {
	for _, mgmt := range []bool{false, true} {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		done := make(chan struct{})
		go func() {
			defer close(done)
			(&bridge{conn: &recordingConn{}, maxLifetime: 200 * time.Millisecond}).handleConn(context.Background(), server, mgmt)
		}()
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(client)
		served := 0
		start := time.Now()
		for time.Since(start) < 3*time.Second {
			if _, err := io.WriteString(client, "{\"ping\":{}}\n"); err != nil {
				break
			}
			if _, err := r.ReadString('\n'); err != nil {
				break
			}
			served++
			time.Sleep(10 * time.Millisecond)
		}
		if served == 0 || time.Since(start) >= 3*time.Second {
			t.Errorf("mgmt=%t: served %d requests for %v", mgmt, served, time.Since(start))
		}
		<-done
	}
}

// Without one, the default, a connection is not closed for its age.
func TestNoConnectionLifetimeByDefault(t *testing.T) {
	l, sock := unixListener(t)
	serveListener(t, &bridge{conn: &recordingConn{}, maxConns: 1}, l)
	c := dialUnix(t, sock)
	r := bufio.NewReader(c)
	for range 3 {
		if _, err := io.WriteString(c, "{\"ping\":{}}\n"); err != nil {
			t.Fatal(err)
		}
		if got, err := r.ReadString('\n'); err != nil || got != "{\"ok\":true}\n" {
			t.Fatalf("got %q, %v", got, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The lifetime reaches the listeners Run starts, and an expired connection
// gives its slot to the next client.
func TestRunAppliesTheConnectionLifetime(t *testing.T) {
	sock := newSockPath(t)
	runBridge(t, &recordingConn{}, Options{Listen: []string{"unix:" + sock}, MaxConns: 1, MaxConnLifetime: 200 * time.Millisecond}, sock)
	holder := dialUnix(t, sock)
	next := dialUnix(t, sock)
	if _, err := io.WriteString(next, "{\"ping\":{}}\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("first client: %v, want the bridge to close it", err)
	}
	if got, err := bufio.NewReader(next).ReadString('\n'); err != nil || got != "{\"ok\":true}\n" {
		t.Errorf("waiting client got %q, %v", got, err)
	}
}

// reopeningConn is a link that reports its reopens, as device.Serial does.
type reopeningConn struct {
	recordingConn
	reopens  atomic.Uint64
	recovery atomic.Bool
}

func (c *reopeningConn) Reconnects() uint64 { return c.reopens.Load() }

func (c *reopeningConn) status() func(context.Context, []byte) ([]byte, error) {
	return func(_ context.Context, req []byte) ([]byte, error) {
		if bytes.Contains(req, []byte(`"status"`)) {
			return fmt.Appendf(nil, `{"hsm":{"status":{"physicalRecovery":%t}}}`, c.recovery.Load()), nil
		}
		return []byte(`{"hsm":{"setTime":{"ok":true}}}`), nil
	}
}

func statusRequests(c *reopeningConn) int {
	n := 0
	for _, r := range c.requests() {
		if r == `{"hsm":{"status":{}}}` {
			n++
		}
	}
	return n
}

// The device behind a reopened link may have rebooted into recovery, so its
// status is read again: once per reopen, whatever traffic brought it about.
func TestStatusIsReadAgainAfterAReconnect(t *testing.T) {
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(prev)
	dev := &reopeningConn{}
	dev.reply = dev.status()
	b := &bridge{conn: dev}
	ping := func() { b.forward(context.Background(), []byte(`{"ping":{}}`), false) }

	ping()
	if n := statusRequests(dev); n != 0 {
		t.Fatalf("%d status requests without a reconnect", n)
	}
	dev.reopens.Store(1)
	ping()
	ping()
	if n := statusRequests(dev); n != 1 || strings.Contains(logged.String(), "recovery") {
		t.Fatalf("%d status requests, log %q", n, logged.String())
	}
	dev.recovery.Store(true)
	dev.reopens.Store(2)
	b.syncTime(context.Background())
	if n := statusRequests(dev); n != 2 || !strings.Contains(logged.String(), "WARNING: the device booted with the physical-recovery strap") {
		t.Fatalf("%d status requests, log %q", n, logged.String())
	}
}
