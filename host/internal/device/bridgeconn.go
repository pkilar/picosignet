package device

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Bridge is a Conn that relays requests through a running `picosignet bridge`
// listener (one that carries +mgmt for management commands) instead of opening
// the serial port. The bridge keeps the port open, so a production device
// stays unlocked across CLI invocations.
//
// Each RoundTrip dials a fresh connection: the bridge enforces a short idle
// deadline per connection, and a CLI may sit at a PIN prompt between requests.
type Bridge struct {
	network string
	addr    string
	timeout time.Duration
}

// ParseBridgeSpec splits "unix:PATH" or "tcp:HOST:PORT" into a network and
// address suitable for net.Dial.
func ParseBridgeSpec(spec string) (network, addr string, err error) {
	scheme, rest, ok := strings.Cut(spec, ":")
	if !ok || rest == "" {
		return "", "", fmt.Errorf("malformed bridge address %q (want unix:PATH or tcp:HOST:PORT)", spec)
	}
	switch scheme {
	case "unix":
		return "unix", rest, nil
	case "tcp":
		if _, _, err := net.SplitHostPort(rest); err != nil {
			return "", "", fmt.Errorf("malformed bridge address %q: %w", spec, err)
		}
		return "tcp", rest, nil
	default:
		return "", "", fmt.Errorf("unsupported bridge scheme %q (want unix or tcp)", scheme)
	}
}

// RemoteBridge reports whether spec names a TCP bridge on another host. The
// bridge protocol is plaintext, so PINs sent to such a bridge cross the
// network in the clear. A malformed spec reports false; DialBridge rejects it.
func RemoteBridge(spec string) bool {
	network, addr, err := ParseBridgeSpec(spec)
	if err != nil || network != "tcp" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" || host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// DialBridge returns a Conn for the bridge listener at spec. No connection is
// made until the first RoundTrip.
func DialBridge(spec string, timeout time.Duration) (*Bridge, error) {
	network, addr, err := ParseBridgeSpec(spec)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Bridge{network: network, addr: addr, timeout: timeout}, nil
}

// RoundTrip sends one request line and reads one response line.
func (b *Bridge) RoundTrip(ctx context.Context, req []byte) ([]byte, error) {
	deadline := time.Now().Add(b.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var dialer net.Dialer
	c, err := dialer.DialContext(dctx, b.network, b.addr)
	if err != nil {
		return nil, fmt.Errorf("connecting to bridge %s:%s: %w", b.network, b.addr, err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("setting bridge deadline: %w", err)
	}

	line := append(append([]byte(nil), req...), '\n')
	if _, err := c.Write(line); err != nil {
		return nil, fmt.Errorf("writing request: %w", err)
	}
	r := bufio.NewReaderSize(io.LimitReader(c, maxLine+1), 4096)
	resp, err := r.ReadBytes('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(resp) > maxLine {
			return nil, errors.New("response exceeds maximum line length")
		}
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if len(resp) > maxLine {
		return nil, errors.New("response exceeds maximum line length")
	}
	return resp[:len(resp)-1], nil
}

// Close is a no-op: connections are per-request.
func (b *Bridge) Close() error { return nil }
