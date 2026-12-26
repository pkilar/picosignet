package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pkilar/picosignet/host/internal/device"
)

// recordingConn is a device.Conn that keeps every request it is given and
// answers with reply, or {"ok":true} when reply is nil.
type recordingConn struct {
	mu    sync.Mutex
	reqs  []string
	reply func(ctx context.Context, req []byte) ([]byte, error)
}

func (c *recordingConn) RoundTrip(ctx context.Context, req []byte) ([]byte, error) {
	c.mu.Lock()
	c.reqs = append(c.reqs, string(req))
	c.mu.Unlock()
	if c.reply != nil {
		return c.reply(ctx, req)
	}
	return []byte(`{"ok":true}`), nil
}
func (c *recordingConn) Close() error { return nil }

func (c *recordingConn) requests() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.reqs)
}

// checkDeviceLine asserts what must hold for anything a signer-only listener
// sends to the device for a client line.
func checkDeviceLine(t *testing.T, client, sent []byte) {
	t.Helper()
	if len(sent) > maxDeviceLine {
		t.Fatalf("forwarded %d bytes, over the device cap", len(sent))
	}
	if len(sent) > len(client) {
		t.Fatalf("forwarded %q, longer than the client line %q", sent, client)
	}
	if bytes.ContainsAny(sent, "\r\n\x00") {
		t.Fatalf("forwarded %q, which holds a raw CR, LF or NUL", sent)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(sent, &obj); err != nil {
		t.Fatalf("forwarded %q, which is not a JSON object: %v", sent, err)
	}
	for k := range obj {
		switch k {
		case "loadKeySigner", "signSshKey", "ping", "getEnclaveMetrics":
		default:
			t.Fatalf("forwarded %q with top-level key %q", sent, k)
		}
	}
}

func isErrorLine(resp []byte) bool {
	var e struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(resp, &e) == nil && e.Error != ""
}

var signerForwardSeeds = []struct{ line, want string }{
	{`{"ping":{}}`, `{"ping":{}}`},
	{` { "signSshKey" : { "key_id" : "k" } } `, `{"signSshKey":{"key_id":"k"}}`},
	// An unknown key is refused, not dropped.
	{`{"signSshKey":{"key_id":"k"},"junk":"CANARY"}`, ""},
	{`{"signSshKey":{"key_id":"k","critical_option":{"force-command":"x"}}}`, ""},
	{`{"signSshKey":{"key_id":"k"},"ping":{}}`, ""},
	{`{}`, ""},
	// A client cannot steer the device clock: setTime is not a signer variant.
	{`{"setTime":{"unixSeconds":4102444800}}`, ""},
	{`{"ping":{},"hsm":{"setTime":{"unixSeconds":4102444800}}}`, ""},
	{`{"HSM":{"factoryReset":{"confirm":"ERASE"}}}`, ""},
	{`[null,null,null,null,{"factoryReset":{"confirm":"ERASE"}}]`, ""},
	{`{"ping":{}} {"hsm":{"status":{}}}`, ""},
	{"{\"ping\":{}}\x00", ""},
	{"not json", ""},
	{"", ""},
}

// A signer-only listener sends the device the rebuilt line or nothing, and
// answers a refused line itself.
func TestSignerForwardSendsOnlyRebuiltLines(t *testing.T) {
	for _, tc := range signerForwardSeeds {
		dev := &recordingConn{}
		resp := (&bridge{conn: dev}).forward(context.Background(), []byte(tc.line), false)
		got := dev.requests()
		if tc.want == "" {
			if len(got) != 0 || !isErrorLine(resp) {
				t.Errorf("forward(%q): device got %q, client got %s; want a local error", tc.line, got, resp)
			}
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("forward(%q): device got %q, want [%q]", tc.line, got, tc.want)
		}
	}
}

func FuzzForwardSignerOnly(f *testing.F) {
	for _, s := range signerForwardSeeds {
		f.Add([]byte(s.line))
	}
	f.Add([]byte(`{"ping":"` + strings.Repeat("a", maxDeviceLine) + `"}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		// The connection scanner never delivers an LF.
		line = bytes.ReplaceAll(line, []byte("\n"), []byte(" "))
		dev := &recordingConn{}
		resp := (&bridge{conn: dev}).forward(context.Background(), line, false)
		switch got := dev.requests(); len(got) {
		case 0:
			if !isErrorLine(resp) {
				t.Fatalf("nothing sent for %q, but the client got %q", line, resp)
			}
		case 1:
			checkDeviceLine(t, line, []byte(got[0]))
		default:
			t.Fatalf("%q became %d device requests", line, len(got))
		}
	})
}

// The device's line cap is enforced to the byte, on the line that would be
// sent: the rebuilt one for signer listeners, the client's own for management.
func TestForwardDeviceCapBoundary(t *testing.T) {
	sized := func(prefix string, n int) string {
		return prefix + strings.Repeat("a", n-len(prefix)-2) + `"}`
	}
	for _, tc := range []struct {
		name string
		mgmt bool
		line string
		sent bool
	}{
		{"signer at cap", false, sized(`{"signSshKey":{"key_id":"`, maxDeviceLine-1) + "}", true},
		{"signer over cap", false, sized(`{"signSshKey":{"key_id":"`, maxDeviceLine) + "}", false},
		{"signer padded over cap but rebuilt under it", false, `{"ping":{}}` + strings.Repeat(" ", maxDeviceLine), true},
		{"management at cap", true, sized(`{"hsm":"`, maxDeviceLine), true},
		{"management over cap", true, sized(`{"hsm":"`, maxDeviceLine+1), false},
	} {
		dev := &recordingConn{}
		resp := (&bridge{conn: dev}).forward(context.Background(), []byte(tc.line), tc.mgmt)
		got := dev.requests()
		switch {
		case tc.sent && (len(got) != 1 || len(got[0]) > maxDeviceLine):
			t.Errorf("%s: device got %d request(s), client got %s", tc.name, len(got), resp)
		case !tc.sent && (len(got) != 0 || string(resp) != `{"error":"request too large (max 16384 bytes)"}`):
			t.Errorf("%s: device got %d request(s), client got %.100s", tc.name, len(got), resp)
		}
	}
}

// Whatever fails on the serial side, a client on either kind of listener
// learns only that the device is unavailable.
func TestDeviceErrorsReachClientsOnlyAsUnavailable(t *testing.T) {
	quietLog(t)
	for _, err := range []error{
		errors.New("recovering serial link: reopening /dev/serial/by-id/usb-pid.codes_PicoSignet_0123-if00: no such file"),
		errors.New("writing request: write /dev/ttyACM0: broken pipe"),
		context.DeadlineExceeded,
		device.ErrReplyTooLarge,
	} {
		for _, mgmt := range []bool{false, true} {
			dev := &recordingConn{reply: func(context.Context, []byte) ([]byte, error) {
				return []byte("partial /dev/ttyACM0"), err
			}}
			got := (&bridge{conn: dev}).forward(context.Background(), []byte(`{"ping":{}}`), mgmt)
			if string(got) != `{"error":"device unavailable"}` {
				t.Errorf("mgmt=%t, %v: client got %s", mgmt, err, got)
			}
		}
	}
}
