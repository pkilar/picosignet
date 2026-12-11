// Package bridge exposes a PicoSignet device's newline-JSON protocol over VSOCK,
// TCP, and Unix sockets, so cerberus ssh-cert-api (or any client of the enclave
// protocol) can talk to the hardware key unmodified. It reproduces the
// enclave's framing and limits (one JSON object per line, 256 KiB max, 32
// concurrent connections, 5 s per-message deadlines) and firewalls device
// management commands away from network clients.
package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/vsock"

	"github.com/pkilar/picosignet/host/internal/device"
	"github.com/pkilar/picosignet/host/internal/hsmproto"
)

const (
	// defaultMaxConns is the enclave's concurrent-connection limit.
	defaultMaxConns = 32
	maxRequest      = 256 * 1024
	// maxDeviceLine is the device's own request-line cap (docs/PROTOCOL.md).
	// The bridge enforces it up front so oversize lines never reach the device.
	maxDeviceLine = 16384
	connDeadline  = 5 * time.Second
	timeSyncEvery = 5 * time.Minute

	// Accept-error backoff bounds: a persistent failure such as EMFILE must
	// not turn the accept loop into a busy spin.
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// Options configures the bridge.
type Options struct {
	// Listen specs: "vsock:PORT", "tcp:HOST:PORT", "unix:PATH" (comma-joined on
	// the CLI, pre-split here). Any entry may carry a "+mgmt" suffix (e.g.
	// "unix:/run/picosignet.sock+mgmt") to allow `hsm` management commands on
	// that listener specifically, independent of AllowRemoteMgmt — see the
	// AllowRemoteMgmt doc for why this matters when a single bridge process
	// serves both a trusted local socket and a network-facing one.
	Listen []string
	// AllowRemoteMgmt permits `hsm` management commands from network clients
	// on *every* configured listener. Off by default: provisioning should
	// happen over the local CLI. Because it applies process-wide, enabling it
	// to reach one trusted listener (e.g. a local unix socket) also opens
	// every other listener in the same invocation (e.g. a vsock/tcp listener
	// meant only for ssh-cert-api's signing traffic) — prefer tagging just
	// the listener that needs it with "+mgmt" in Listen instead.
	AllowRemoteMgmt bool
	// MaxConns bounds concurrent connections per listener; 0 selects the
	// enclave default (32).
	MaxConns int
	// MaxConnsPerIP bounds concurrent connections from one source IP on tcp
	// listeners, so a single client cannot hold every slot. Excess connections
	// get an error line and are closed. 0 disables the cap. It does not apply
	// to unix or vsock listeners.
	MaxConnsPerIP int
}

type boundListener struct {
	net.Listener
	allowMgmt bool
}

// Run starts the listeners and the time-sync loop, forwarding traffic to conn
// until ctx is cancelled.
func Run(ctx context.Context, conn device.Conn, opts Options) error {
	b := &bridge{
		conn:            conn,
		allowRemoteMgmt: opts.AllowRemoteMgmt,
		maxConns:        opts.MaxConns,
		maxPerIP:        opts.MaxConnsPerIP,
	}
	if b.maxConns <= 0 {
		b.maxConns = defaultMaxConns
	}

	var listeners []boundListener
	for _, spec := range opts.Listen {
		raw, mgmt := splitMgmtSuffix(spec)
		l, err := listen(raw)
		if err != nil {
			for _, prev := range listeners {
				_ = prev.Close()
			}
			return fmt.Errorf("listen %q: %w", spec, err)
		}
		listeners = append(listeners, boundListener{Listener: l, allowMgmt: mgmt})
		warnExposure(raw, l, mgmt)
		if mgmt {
			log.Printf("bridge: listening on %s (management commands allowed)", raw)
		} else {
			log.Printf("bridge: listening on %s", raw)
		}
	}
	if len(listeners) == 0 {
		return errors.New("no listeners configured")
	}

	// Close listeners on shutdown to unblock Accept.
	context.AfterFunc(ctx, func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	})

	var wg sync.WaitGroup
	b.syncTime(ctx) // best-effort initial sync
	wg.Add(1)
	go func() {
		defer wg.Done()
		b.timeSyncLoop(ctx)
	}()

	for _, l := range listeners {
		wg.Add(1)
		go func(l boundListener) {
			defer wg.Done()
			b.acceptLoop(ctx, l)
		}(l)
	}
	wg.Wait()
	return nil
}

// warnExposure logs a startup warning for listeners that reach beyond the
// local host, since anyone who can connect can request certificates.
func warnExposure(spec string, l net.Listener, mgmt bool) {
	for _, w := range exposureWarnings(spec, l.Addr(), mgmt) {
		log.Printf("bridge: WARNING: %s", w)
	}
}

// exposureWarnings returns the warnings for one listener. A management
// listener gets a second, stronger one when it is reachable by more than the
// local administrator: its clients can lock, re-key or erase the device, and
// they send PINs over it.
func exposureWarnings(spec string, addr net.Addr, mgmt bool) []string {
	var out []string
	who := ""
	switch a := addr.(type) {
	case *net.TCPAddr:
		if !a.IP.IsLoopback() {
			who = "any host that can reach it"
			out = append(out, fmt.Sprintf("%s is not a loopback address; %s can request certificates from the device", spec, who))
		}
	case *net.UnixAddr:
		if !mgmt {
			break
		}
		// Connecting to a unix socket takes write permission on it. The
		// packaged unit sets UMask=0077; a manual run inherits the caller's.
		if fi, err := os.Stat(a.Name); err == nil && fi.Mode().Perm()&0o022 != 0 {
			out = append(out, fmt.Sprintf("%s allows management commands and is writable by group or others (mode %04o); they can lock, re-key or factory-reset the device", spec, fi.Mode().Perm()))
		}
	default:
		if strings.HasPrefix(spec, "vsock:") {
			who = "every guest VM"
			out = append(out, fmt.Sprintf("%s is a vsock listener; on a hypervisor host %s can connect and request certificates from the device", spec, who))
		}
	}
	if mgmt && who != "" {
		out = append(out, fmt.Sprintf("%s allows management commands: %s can lock, re-key or factory-reset the device, and PINs sent to it cross that link unencrypted; keep management on a unix socket", spec, who))
	}
	return out
}

type bridge struct {
	conn            device.Conn
	allowRemoteMgmt bool
	maxConns        int
	maxPerIP        int
}

// splitMgmtSuffix strips a trailing "+mgmt" from a listen spec, reporting
// whether it was present.
func splitMgmtSuffix(spec string) (string, bool) {
	if raw, ok := strings.CutSuffix(spec, "+mgmt"); ok {
		return raw, true
	}
	return spec, false
}

func listen(spec string) (net.Listener, error) {
	scheme, addr, ok := strings.Cut(spec, ":")
	if !ok {
		return nil, fmt.Errorf("malformed listen spec %q (want scheme:addr)", spec)
	}
	switch scheme {
	case "vsock":
		var port uint32
		if _, err := fmt.Sscanf(addr, "%d", &port); err != nil {
			return nil, fmt.Errorf("invalid vsock port %q: %w", addr, err)
		}
		return vsock.Listen(port, nil)
	case "tcp":
		return net.Listen("tcp", addr)
	case "unix":
		return net.Listen("unix", addr)
	default:
		return nil, fmt.Errorf("unknown listen scheme %q", scheme)
	}
}

// acceptLoop takes a connection slot *before* calling Accept, so when every
// slot is busy further clients wait in the kernel's listen backlog instead of
// being accepted and parked on an idle goroutine.
func (b *bridge) acceptLoop(ctx context.Context, l boundListener) {
	sem := make(chan struct{}, b.maxConns)
	var perIP *ipLimiter
	if b.maxPerIP > 0 && isTCP(l.Addr()) {
		perIP = newIPLimiter(b.maxPerIP)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	backoff := time.Duration(0)
	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, err := l.Accept()
		if err != nil {
			<-sem
			if ctx.Err() != nil {
				return
			}
			backoff = nextBackoff(backoff)
			log.Printf("bridge: accept error (retrying in %v): %v", backoff, err)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			continue
		}
		backoff = 0
		var ip string
		if perIP != nil {
			ip = remoteIP(conn.RemoteAddr())
			if !perIP.acquire(ip) {
				_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = conn.Write(append(errorLine("too many connections from this address"), '\n'))
				_ = conn.Close()
				<-sem
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if perIP != nil {
				defer perIP.release(ip)
			}
			b.handleConn(ctx, conn, l.allowMgmt)
		}()
	}
}

// nextBackoff doubles the delay from acceptBackoffMin up to acceptBackoffMax.
func nextBackoff(cur time.Duration) time.Duration {
	if cur < acceptBackoffMin {
		return acceptBackoffMin
	}
	return min(cur*2, acceptBackoffMax)
}

func isTCP(a net.Addr) bool {
	_, ok := a.(*net.TCPAddr)
	return ok
}

func remoteIP(a net.Addr) string {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.String()
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

// ipLimiter counts concurrent connections per source IP.
type ipLimiter struct {
	mu    sync.Mutex
	max   int
	count map[string]int
}

func newIPLimiter(max int) *ipLimiter {
	return &ipLimiter{max: max, count: make(map[string]int)}
}

func (l *ipLimiter) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count[ip] >= l.max {
		return false
	}
	l.count[ip]++
	return true
}

func (l *ipLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count[ip]--; l.count[ip] <= 0 {
		delete(l.count, ip)
	}
}

func (b *bridge) handleConn(ctx context.Context, conn net.Conn, listenerAllowsMgmt bool) {
	defer func() { _ = conn.Close() }()
	context.AfterFunc(ctx, func() { _ = conn.Close() })

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), maxRequest)
	scanner.Split(splitCompleteLines)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(connDeadline))
		if !scanner.Scan() {
			if errors.Is(scanner.Err(), bufio.ErrTooLong) {
				rejectOversize(conn)
			}
			return
		}
		resp := b.forward(ctx, scanner.Bytes(), listenerAllowsMgmt)
		_ = conn.SetWriteDeadline(time.Now().Add(connDeadline))
		if _, err := conn.Write(append(resp, '\n')); err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// splitCompleteLines is bufio.ScanLines minus the final-token rule: bytes
// without a terminating newline are discarded, never delivered. Otherwise a
// read timeout or a client that disconnects mid-line would hand the partial
// request to the device as if it were complete.
func splitCompleteLines(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, bytes.TrimSuffix(data[:i], []byte("\r")), nil
	}
	if atEOF {
		return len(data), nil, nil
	}
	return 0, nil, nil
}

// rejectOversize tells the client why it is being disconnected, then drains a
// bounded amount of its remaining input so closing with unread data does not
// RST the connection before the client has read the error.
func rejectOversize(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write(append(errorLine(fmt.Sprintf("request too large (max %d bytes)", maxRequest)), '\n'))
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 1<<20))
}

// forward applies the management firewall, then relays the line to the
// device. Management is allowed if either the process-wide AllowRemoteMgmt
// flag is set, or the listener this connection arrived on was specifically
// tagged "+mgmt" — so opting one trusted listener in doesn't silently open
// every other listener in the same bridge invocation. Otherwise the device
// gets hsmproto.SignerLine's rebuilt copy of the request, never the client's
// own bytes, so it cannot read a command the firewall did not see.
func (b *bridge) forward(ctx context.Context, line []byte, listenerAllowsMgmt bool) []byte {
	var req []byte
	if b.allowRemoteMgmt || listenerAllowsMgmt {
		// Copy: scanner.Bytes() is only valid until the next Scan.
		req = append([]byte(nil), line...)
	} else {
		var err error
		req, err = hsmproto.SignerLine(line)
		switch {
		case errors.Is(err, hsmproto.ErrManagementLine):
			return errorLine("management commands are not permitted over the network")
		case err != nil:
			// The prefix the device and the enclave use for a line that does
			// not parse.
			return errorLine("json.Unmarshal failed: " + err.Error())
		}
	}
	if len(req) > maxDeviceLine {
		return errorLine(fmt.Sprintf("request too large (max %d bytes)", maxDeviceLine))
	}
	resp, err := b.conn.RoundTrip(ctx, req)
	if err != nil {
		// Detail (device paths, link state) stays in the log, not on the wire.
		log.Printf("bridge: device error: %v", err)
		return errorLine("device unavailable")
	}
	return resp
}

func (b *bridge) timeSyncLoop(ctx context.Context) {
	t := time.NewTicker(timeSyncEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.syncTime(ctx)
		}
	}
}

// syncTime pushes the host's wall clock to the device. Sent by the bridge
// itself, so it bypasses the management firewall.
func (b *bridge) syncTime(ctx context.Context) {
	req := hsmproto.Request{SetTime: &hsmproto.SetTimeReq{UnixSeconds: time.Now().Unix()}}
	line, err := req.Marshal()
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, connDeadline)
	defer cancel()
	resp, err := b.conn.RoundTrip(cctx, line)
	if err != nil {
		log.Printf("bridge: time sync failed: %v", err)
		return
	}
	var r hsmproto.Response
	switch {
	case json.Unmarshal(resp, &r) != nil:
		log.Printf("bridge: time sync: unparseable device reply: %s", clip(resp))
	case r.Error != nil:
		log.Printf("bridge: time sync rejected: %q", *r.Error)
	case r.Hsm == nil:
		log.Printf("bridge: time sync: empty device reply: %s", clip(resp))
	case r.Hsm.Error != nil:
		log.Printf("bridge: time sync rejected: %q: %q", r.Hsm.Error.Code, r.Hsm.Error.Message)
	case r.Hsm.SetTime == nil || !r.Hsm.SetTime.Ok:
		log.Printf("bridge: time sync not acknowledged: %s", clip(resp))
	}
}

// clip quotes a device reply for logging, bounded in length.
func clip(b []byte) string {
	const limit = 200
	if len(b) > limit {
		return fmt.Sprintf("%q...", b[:limit])
	}
	return fmt.Sprintf("%q", b)
}

func errorLine(msg string) []byte {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return b
}
