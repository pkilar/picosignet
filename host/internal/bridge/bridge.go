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
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// MaxConnLifetime closes a client connection this long after it was
	// accepted, so a slot cannot be held for ever by a client that keeps
	// sending. 0, the default, sets no limit.
	MaxConnLifetime time.Duration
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
		maxLifetime:     opts.MaxConnLifetime,
	}
	if b.maxConns <= 0 {
		b.maxConns = defaultMaxConns
	}

	var listeners []boundListener
	for _, spec := range opts.Listen {
		raw, mgmt := splitMgmtSuffix(spec)
		// Warnings and refusals follow what the listener really permits,
		// whichever option permitted it.
		mgmt = mgmt || opts.AllowRemoteMgmt
		l, err := listen(raw, mgmt)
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
	b.checkRecovery(ctx)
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
		if abstractSocket(a.Name) {
			out = append(out, fmt.Sprintf("%s is an abstract socket, which has no file permissions; any local user in this network namespace can request certificates from the device", spec))
			break
		}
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
	maxLifetime     time.Duration
	// seenReconnects is the link's reopen count when its status was last read.
	seenReconnects atomic.Uint64
}

// reconnector is implemented by a link that can be reopened behind the
// bridge's back; the count goes up each time it is.
type reconnector interface{ Reconnects() uint64 }

// splitMgmtSuffix strips a trailing "+mgmt" from a listen spec, reporting
// whether it was present.
func splitMgmtSuffix(spec string) (string, bool) {
	if raw, ok := strings.CutSuffix(spec, "+mgmt"); ok {
		return raw, true
	}
	return spec, false
}

// abstractSocket reports whether a unix socket name is in Linux's abstract
// namespace, where nothing limits who may connect.
func abstractSocket(name string) bool {
	return name != "" && (name[0] == '@' || name[0] == 0)
}

// listen opens one listener. mgmt says whether it will carry management
// commands. Specs that would bind something other than what they say are
// refused.
func listen(spec string, mgmt bool) (net.Listener, error) {
	scheme, addr, ok := strings.Cut(spec, ":")
	if !ok {
		return nil, fmt.Errorf("malformed listen spec %q (want scheme:addr)", spec)
	}
	switch scheme {
	case "vsock":
		port, err := strconv.ParseUint(addr, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid vsock port %q: %w", addr, err)
		}
		if port == math.MaxUint32 {
			return nil, fmt.Errorf("invalid vsock port %q: it means any port", addr)
		}
		return vsock.Listen(uint32(port), nil)
	case "tcp":
		// An empty address listens on every interface, on a port nobody chose.
		if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
			return nil, fmt.Errorf("invalid tcp address %q (want HOST:PORT)", addr)
		}
		return net.Listen("tcp", addr)
	case "unix":
		// An empty name makes an abstract socket with a random name.
		if addr == "" {
			return nil, errors.New("empty unix socket path")
		}
		if mgmt && abstractSocket(addr) {
			return nil, errors.New("management commands are not allowed on an abstract socket, which any local user can connect to; use a filesystem path")
		}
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
	// Stopped on return: ctx lives as long as the bridge, and would otherwise
	// keep every connection it ever saw.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if b.maxLifetime > 0 {
		expire := time.AfterFunc(b.maxLifetime, func() { _ = conn.Close() })
		defer expire.Stop()
	}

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
	b.noteReconnect(ctx)
	return resp
}

// noteReconnect reads the device's status again if the link has been reopened
// since it was last read: the device behind it may have rebooted.
func (b *bridge) noteReconnect(ctx context.Context) {
	r, ok := b.conn.(reconnector)
	if !ok {
		return
	}
	if n := r.Reconnects(); b.seenReconnects.Swap(n) != n {
		b.checkRecovery(ctx)
	}
}

// checkRecovery warns when the device booted with its physical-recovery strap
// set, or still holds unauthenticated records. The bridge carries on either
// way.
func (b *bridge) checkRecovery(ctx context.Context) {
	req := hsmproto.Request{Status: &hsmproto.Empty{}}
	line, err := req.Marshal()
	if err != nil {
		log.Printf("bridge: reading device status: %v", err)
		return
	}
	resp, err := b.conn.RoundTrip(ctx, line)
	if err != nil {
		log.Printf("bridge: reading device status: %v", err)
		return
	}
	var r hsmproto.Response
	if json.Unmarshal(resp, &r) != nil || r.Hsm == nil || r.Hsm.Status == nil {
		log.Printf("bridge: reading device status: unexpected reply: %s", clip(resp))
		return
	}
	if r.Hsm.Status.PhysicalRecovery {
		log.Printf("bridge: WARNING: the device booted with the physical-recovery strap set: anyone who can reach its management commands can erase or reflash it without the PIN, and it refuses to unlock; remove the jumper and power-cycle it")
	}
	if r.Hsm.Status.LegacyRecords {
		log.Printf("bridge: WARNING: the device still holds flash records from older firmware, which are not authenticated; unlock it once to have them rewritten")
	}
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
	// No deadline of its own: it would also count the wait for the link, and an
	// exchange started with almost none of it left fails and takes the link
	// down, which relocks a production device. The link bounds every exchange.
	resp, err := b.conn.RoundTrip(ctx, line)
	if err != nil {
		log.Printf("bridge: time sync failed: %v", err)
		return
	}
	b.noteReconnect(ctx)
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
