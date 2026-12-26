// Package device talks to the PicoSignet hardware over its USB CDC-ACM serial port,
// speaking the same newline-delimited JSON the cerberus enclave does. A single
// device processes one request at a time, so RoundTrip is serialized.
package device

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.bug.st/serial"

	"github.com/pkilar/picosignet/host/internal/hsmproto"
)

// USB identifiers the firmware advertises. 0x1209 is the pid.codes community
// VID; the PID is a PicoSignet allocation (interim — see docs/PROTOCOL.md). The
// product string "PicoSignet" also appears under /dev/serial/by-id for matching.
const (
	usbVID = "1209"
	usbPID = "000A"
)

// DefaultTimeout bounds a single request/response exchange. It must exceed the
// device's slowest operation (Argon2id unlock).
const DefaultTimeout = 10 * time.Second

const (
	// maxLine caps an inbound response line.
	maxLine = 64 * 1024
	// maxDiscard bounds how much of a longer line is read to find its end.
	maxDiscard = 1 << 20
)

// ErrReplyTooLarge reports a response line longer than the cap. All of it was
// read and discarded, so the link is still in step and stays open.
var ErrReplyTooLarge = errors.New("response exceeds maximum line length")

// Conn is the device transport the bridge and CLI depend on.
type Conn interface {
	RoundTrip(ctx context.Context, req []byte) ([]byte, error)
	Close() error
}

// linkPort is the subset of serial.Port the exchange needs; narrowing it lets
// tests drive RoundTrip with a fake port.
type linkPort interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
	SetReadTimeout(t time.Duration) error
	ResetInputBuffer() error
}

// Serial is a Conn backed by a CDC-ACM serial port.
type Serial struct {
	// lock is a 1-slot channel rather than a mutex so a caller queued behind a
	// slow exchange can give up when its context ends instead of blocking.
	lock chan struct{}

	// portMu guards port and closed. Close takes it without the exchange lock
	// so it can interrupt an exchange stuck on a dead device.
	portMu sync.Mutex
	port   linkPort
	closed bool

	r       *bufio.Reader
	timeout time.Duration
	path    string
	open    func(path string) (linkPort, error)
	// deadline bounds the exchange in flight; only touched under lock.
	deadline time.Time
	// poisoned is set after any failed exchange: the device may still emit a
	// late response, so the link must be reopened before the next request to
	// avoid delivering a stale response to the wrong caller.
	poisoned bool
	// identity is the serial the device reported when the link was first
	// opened; only touched under lock.
	identity   string
	reconnects atomic.Uint64
}

func openSerialPort(path string) (linkPort, error) {
	// Baud rate is irrelevant for USB CDC-ACM but the API requires one.
	return serial.Open(path, &serial.Mode{BaudRate: 115200})
}

func newSerial(port linkPort, path string, timeout time.Duration, open func(string) (linkPort, error)) *Serial {
	s := &Serial{
		lock:    make(chan struct{}, 1),
		port:    port,
		timeout: timeout,
		path:    path,
		open:    open,
	}
	s.r = bufio.NewReaderSize(exchangeReader{s}, 4096)
	return s
}

// sysfsUSBRoot is the Linux sysfs directory with one entry per USB device.
// A package variable so tests can point the scan at a synthetic tree.
var sysfsUSBRoot = "/sys/bus/usb/devices"

// usbDeviceAttached reports whether a USB device advertising the PicoSignet
// VID:PID is currently attached. It is a best-effort, Linux-only diagnostic
// that lets Discover tell "device unplugged" apart from "device present but no
// serial port"; on other platforms or any error it reports false so Discover
// falls back to its generic message.
func usbDeviceAttached() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return sysfsHasDevice(sysfsUSBRoot, usbVID, usbPID)
}

// sysfsHasDevice scans a sysfs USB-devices tree for a device whose
// idVendor/idProduct match vid/pid. sysfs writes these as lowercase 4-digit
// hex with a trailing newline, so matching is trimmed and case-insensitive.
// Only device directories carry idVendor, so the glob skips interface nodes.
func sysfsHasDevice(root, vid, pid string) bool {
	vidPaths, err := filepath.Glob(filepath.Join(root, "*", "idVendor"))
	if err != nil {
		return false
	}
	for _, vidPath := range vidPaths {
		gotVID, err := os.ReadFile(vidPath)
		if err != nil || !strings.EqualFold(strings.TrimSpace(string(gotVID)), vid) {
			continue
		}
		gotPID, err := os.ReadFile(filepath.Join(filepath.Dir(vidPath), "idProduct"))
		if err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(gotPID)), pid) {
			return true
		}
	}
	return false
}

// Open opens the device at path. An empty path triggers Discover.
func Open(path string, timeout time.Duration) (*Serial, error) {
	return OpenSerial(path, "", timeout)
}

// OpenSerial is Open with an optional USB serial string used to pick among
// several attached devices when path is empty.
func OpenSerial(path, usbSerial string, timeout time.Duration) (*Serial, error) {
	if path == "" {
		discovered, err := DiscoverSerial(usbSerial)
		if err != nil {
			return nil, err
		}
		path = discovered
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	port, err := openSerialPort(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	if err := port.SetReadTimeout(timeout); err != nil {
		_ = port.Close()
		return nil, fmt.Errorf("setting read timeout: %w", err)
	}
	s := newSerial(port, path, timeout, openSerialPort)
	if err := s.identify(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("identifying the device on %s: %w", path, err)
	}
	return s, nil
}

// Reconnects counts the times the link has been reopened.
func (s *Serial) Reconnects() uint64 { return s.reconnects.Load() }

// errTimeout wraps both sentinels so callers can match either
// context.DeadlineExceeded or os.ErrDeadlineExceeded.
func errTimeout(what string) error {
	return fmt.Errorf("%s: %w: %w", what, context.DeadlineExceeded, os.ErrDeadlineExceeded)
}

func (s *Serial) curPort() linkPort {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	return s.port
}

// RoundTrip writes one request line and reads one response line. The whole
// exchange must finish within the configured timeout (or the tighter ctx
// deadline); the budget is per exchange, not per read, so a device dripping
// one byte at a time cannot hold the link forever.
func (s *Serial) RoundTrip(ctx context.Context, req []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.lock <- struct{}{}:
		defer func() { <-s.lock }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	// A previous exchange failed mid-flight (e.g. a read timeout). The device
	// may still emit that response later, so reopen the port — discarding any
	// buffered or in-flight bytes — before issuing a new request. Otherwise a
	// stale response could be returned to the wrong caller.
	if s.poisoned {
		if err := s.reconnect(); err != nil {
			return nil, fmt.Errorf("recovering serial link: %w", err)
		}
	}

	// The wait for the lock may have consumed the caller's budget.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.deadline = time.Now().Add(s.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(s.deadline) {
		s.deadline = d
	}

	// Anything received before we send is unsolicited; drop it so it cannot be
	// returned as this request's reply.
	port := s.curPort()
	if err := port.ResetInputBuffer(); err != nil {
		s.poisoned = true
		return nil, fmt.Errorf("discarding stale input: %w", err)
	}
	s.r.Reset(exchangeReader{s})

	line := append(append([]byte(nil), req...), '\n')
	if n, err := port.Write(line); err != nil || n != len(line) {
		// A request cut short leaves the device waiting for the rest of a line.
		s.poisoned = true
		if err == nil {
			err = io.ErrShortWrite
		}
		return nil, fmt.Errorf("writing request: %w", err)
	}
	resp, err := s.readLine()
	if err != nil && !errors.Is(err, ErrReplyTooLarge) {
		// Any other read failure (timeout included) leaves framing
		// desynchronized.
		s.poisoned = true
		return nil, err
	}
	if s.r.Buffered() > 0 {
		// The device sent more than one line for one request; we cannot tell
		// which belongs to whom, so do not hand either out.
		s.poisoned = true
		return nil, errors.New("unexpected extra data after response")
	}
	if err != nil {
		return nil, err
	}
	return resp[:len(resp)-1], nil // strip trailing newline
}

// readLine reads up to and including the next newline. A line longer than
// maxLine is read to its end without being kept and reported as
// ErrReplyTooLarge: giving up in the middle would mean reopening the port, and
// that relocks a production device. ReadSlice yields in buffer-sized chunks,
// so both caps are enforced while reading rather than after an unbounded
// accumulation.
func (s *Serial) readLine() ([]byte, error) {
	var acc []byte
	total := 0
	for {
		chunk, err := s.r.ReadSlice('\n')
		total += len(chunk)
		switch {
		case total > maxDiscard:
			// Garbled framing — treat the link as untrustworthy.
			return nil, fmt.Errorf("reading response: no end of line within %d bytes", maxDiscard)
		case total > maxLine:
			acc = nil
		default:
			acc = append(acc, chunk...)
		}
		switch {
		case err == nil:
			if total > maxLine {
				return nil, ErrReplyTooLarge
			}
			return acc, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, os.ErrDeadlineExceeded):
			return nil, errTimeout("reading response")
		default:
			return nil, fmt.Errorf("reading response: %w", err)
		}
	}
}

// drainTimeout bounds how long reconnect waits for stale bytes to stop
// arriving before trusting the link again.
const drainTimeout = 100 * time.Millisecond

// drainMax bounds the whole drain. A device still sending after this long is
// not finishing a late reply, and waiting on it would hold the link forever.
const drainMax = time.Second

// reconnect closes and reopens the serial port and brings the link back into
// step before clearing the poisoned flag. The caller must hold the exchange
// lock.
//
// Reopening the OS handle does not by itself guarantee a clean slate: the
// underlying serial library issues no explicit flush, and a still-in-flight
// device write (e.g. a response to the request the previous, poisoned
// exchange gave up on) can land on the newly reopened port moments later,
// where it would otherwise be misdelivered as the answer to an unrelated
// subsequent request. So the port is drained, and then identify waits for the
// device to answer a request of its own: that also proves the same device is
// still there.
func (s *Serial) reconnect() error {
	s.portMu.Lock()
	if s.closed {
		s.portMu.Unlock()
		return errors.New("device closed")
	}
	if s.port != nil {
		_ = s.port.Close()
		s.port = nil
	}
	s.portMu.Unlock()

	// Open and drain without portMu: Close must not wait behind a device that
	// is slow to open or keeps sending.
	port, err := s.open(s.path)
	if err != nil {
		return fmt.Errorf("reopening %s: %w", s.path, err)
	}
	// Installed before the handshake, so Close can interrupt it.
	s.portMu.Lock()
	if s.closed {
		s.portMu.Unlock()
		_ = port.Close()
		return errors.New("device closed")
	}
	s.port = port
	s.portMu.Unlock()

	err = s.resync(port)

	s.portMu.Lock()
	defer s.portMu.Unlock()
	if s.closed {
		// Close already closed the port.
		return errors.New("device closed")
	}
	if err != nil {
		_ = port.Close()
		s.port = nil
		return fmt.Errorf("reopening %s: %w", s.path, err)
	}
	s.poisoned = false
	s.reconnects.Add(1)
	// Reopening drops DTR, which the firmware treats as a host disconnect and
	// re-locks. Operators need to see why a device suddenly wants unlocking.
	log.Printf("device: reopened %s after a failed exchange; this dropped DTR, which re-locks a production device until it is unlocked again", s.path)
	return nil
}

// resync discards what a freshly reopened port has to say and then identifies
// the device on it.
func (s *Serial) resync(port linkPort) error {
	if !drainStale(port) {
		return errors.New("device keeps sending unsolicited data")
	}
	if err := port.SetReadTimeout(s.timeout); err != nil {
		return fmt.Errorf("setting read timeout: %w", err)
	}
	return s.identify()
}

// identify asks the device for its status and remembers the serial it
// reports, or compares it with the one remembered. The device answers in
// request order, so every line ahead of the status reply belongs to an earlier,
// abandoned request and is discarded. The serial names a device, it does not
// authenticate it: hardware built to lie can report any serial. The caller must
// hold the exchange lock, or be the only user of s.
func (s *Serial) identify() error {
	line, err := (&hsmproto.Request{Status: &hsmproto.Empty{}}).Marshal()
	if err != nil {
		return err
	}
	s.deadline = time.Now().Add(s.timeout)
	port := s.curPort()
	if err := port.ResetInputBuffer(); err != nil {
		return fmt.Errorf("discarding stale input: %w", err)
	}
	s.r.Reset(exchangeReader{s})
	line = append(line, '\n')
	if n, err := port.Write(line); err != nil || n != len(line) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("writing status request: %w", err)
	}
	var serialNo string
	for serialNo == "" {
		reply, err := s.readLine()
		if errors.Is(err, ErrReplyTooLarge) {
			continue
		}
		if err != nil {
			return fmt.Errorf("no answer to a status request: %w", err)
		}
		var resp hsmproto.Response
		if json.Unmarshal(reply, &resp) == nil && resp.Hsm != nil && resp.Hsm.Status != nil {
			serialNo = resp.Hsm.Status.Serial
		}
	}
	// If the abandoned request was itself a status, the line just read answered
	// that one and ours is still coming.
	if !drainStale(port) {
		return errors.New("device keeps sending unsolicited data")
	}
	if s.identity != "" && serialNo != s.identity {
		return fmt.Errorf("a different device answers there (serial %.64q, expected %.64q); refusing to use it", serialNo, s.identity)
	}
	s.identity = serialNo
	return nil
}

// drainStale reads and discards bytes until drainTimeout passes with none
// arriving, or a real read error occurs. Best-effort — it cannot prove the
// link is clean, only reduce the odds of a stale response surviving. It
// reports false if the device was still sending when drainMax ran out.
func drainStale(port linkPort) bool {
	_ = port.SetReadTimeout(drainTimeout)
	buf := make([]byte, 256)
	for end := time.Now().Add(drainMax); time.Now().Before(end); {
		n, err := port.Read(buf)
		if err != nil || n == 0 {
			return true
		}
	}
	return false
}

// Close closes the underlying port. It deliberately skips the exchange lock so
// it can unblock a stuck exchange; later reconnects are refused.
func (s *Serial) Close() error {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	s.closed = true
	if s.port == nil {
		// A reconnect is between closing the old port and installing the new
		// one; it sees closed and discards the new one.
		return nil
	}
	return s.port.Close()
}

// exchangeReader feeds bufio from the current port, enforcing the exchange
// deadline on every read and converting go.bug.st/serial's (0, nil) timeout
// signal into an error so ReadSlice terminates instead of spinning.
type exchangeReader struct {
	s *Serial
}

func (e exchangeReader) Read(b []byte) (int, error) {
	remaining := time.Until(e.s.deadline)
	if remaining <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	p := e.s.curPort()
	if err := p.SetReadTimeout(remaining); err != nil {
		return 0, err
	}
	n, err := p.Read(b)
	if err == nil && n == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return n, err
}
