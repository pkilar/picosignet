// Hostile request lines sent straight to the device, with no bridge in front:
// each gets exactly one documented reply and none of them runs a command.
package differential

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	maxLine = 16 * 1024

	errNotObject = "json.Unmarshal failed: request must be a JSON object"
	errTooLong   = "request too large (max 16384 bytes)"
	errVariants  = "multiple request variants set; expected exactly one"
	parseError   = "json.Unmarshal failed: "

	// wipe would destroy the key if any hostile line smuggled it through.
	wipe = `{"hsm":{"factoryReset":{"confirm":"ERASE"}}}`
)

// runLines feeds input to one simulator run and returns every reply line it
// wrote before exiting, so an extra or missing reply cannot go unnoticed.
func runLines(t *testing.T, input string, args ...string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, simBinary, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("simulator: %v", err)
	}
	if len(out) == 0 || out[len(out)-1] != '\n' {
		t.Fatalf("output does not end with a newline: %q", out)
	}
	return strings.Split(string(bytes.TrimSuffix(out, []byte("\n"))), "\n")
}

type reply struct {
	Error string          `json:"error"`
	Pong  json.RawMessage `json:"pong"`
	Sign  json.RawMessage `json:"signSshKey"`
	Hsm   *struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
		Status *struct {
			State      string `json:"state"`
			KeyPresent bool   `json:"keyPresent"`
		} `json:"status"`
	} `json:"hsm"`
}

func parseReply(t *testing.T, line string) reply {
	t.Helper()
	var r reply
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("reply is not one JSON object: %v (%q)", err, line)
	}
	return r
}

const devSetup = `{"hsm":{"init":{"mode":"dev"}}}` + "\n" + `{"hsm":{"generateKey":{}}}` + "\n"

const statusLine = `{"hsm":{"status":{}}}`

func wantKeyIntact(t *testing.T, line string) {
	t.Helper()
	r := parseReply(t, line)
	if r.Hsm == nil || r.Hsm.Status == nil || r.Hsm.Status.State != "devReady" || !r.Hsm.Status.KeyPresent {
		t.Errorf("device no longer devReady with its key: %s", line)
	}
}

func TestHostileLinesGetOneDocumentedReplyAndRunNothing(t *testing.T) {
	sign := signReq(ed25519Key(t), "k", []string{"a"}, "1h", nil, nil, nil)
	withHsm := func(variant string) string {
		return strings.TrimSuffix(variant, "}") + "," + wipe[1:]
	}
	// want is the exact error; a trailing space marks a required prefix.
	cases := []struct{ name, line, want string }{
		{"array", "[" + wipe + "]", errNotObject},
		{"array-of-signer-request", "[" + sign + "]", errNotObject},
		{"positional-array", `[null,null,null,null,{"factoryReset":{"confirm":"ERASE"}}]`, errNotObject},
		{"string", `"ping"`, errNotObject},
		{"null", "null", errNotObject},
		{"empty-line", "", errNotObject},
		{"blank-line", " \t ", errNotObject},
		{"bare-crlf", "\r", errNotObject},
		{"byte-order-mark", "\xef\xbb\xbf" + wipe, errNotObject},
		{"nul-first", "\x00" + wipe, errNotObject},
		{"trailing-garbage", wipe + " x", parseError},
		{"trailing-object", `{"ping":{}}` + wipe, parseError},
		{"trailing-nul", wipe + "\x00", parseError},
		{"unterminated-object", wipe[:len(wipe)-1], parseError},
		{"duplicate-hsm", `{"hsm":{"status":{}},` + wipe[1:], parseError},
		{"duplicate-hsm-then-null", strings.TrimSuffix(wipe, "}") + `,"hsm":null}`, parseError},
		{"invalid-utf8-in-command", strings.Replace(wipe, "ERASE", "ERASE\xff", 1), parseError},
		{"invalid-utf8-in-key-name", "{\"\xff\":1," + wipe[1:], parseError},
		{"invalid-utf8-in-key-id", strings.Replace(sign, `"key_id":"k"`, "\"key_id\":\"\xc3\x28\"", 1), parseError},
		{"invalid-utf8-overlong-slash", strings.Replace(sign, `"key_id":"k"`, "\"key_id\":\"\xc0\xaf\"", 1), parseError},
		{"sign-plus-hsm", withHsm(sign), errVariants},
		{"ping-plus-hsm", withHsm(`{"ping":{}}`), errVariants},
		{"loadKeySigner-plus-hsm", withHsm(`{"loadKeySigner":{}}`), errVariants},
		{"metrics-plus-hsm", withHsm(`{"getEnclaveMetrics":{}}`), errVariants},
		{"no-variant", "{}", "unexpected command"},
		{"null-hsm", `{"hsm":null}`, "unexpected command"},
	}

	input := devSetup
	for _, tc := range cases {
		input += tc.line + "\n"
	}
	input += statusLine + "\n"
	out := runLines(t, input, "--fixed-time", itoa(stateT))
	if len(out) != len(cases)+3 {
		t.Fatalf("%d reply lines for %d requests:\n%s", len(out), len(cases)+3, strings.Join(out, "\n"))
	}
	for i, tc := range cases {
		r := parseReply(t, out[i+2])
		ok := r.Error == tc.want
		if tc.want == parseError {
			ok = strings.HasPrefix(r.Error, parseError)
		}
		if !ok || r.Sign != nil || r.Pong != nil || r.Hsm != nil {
			t.Errorf("%s: reply %s, want only error %q", tc.name, out[i+2], tc.want)
		}
	}
	wantKeyIntact(t, out[len(out)-1])
}

func TestTwoHsmCommandsInOneLineRunNeither(t *testing.T) {
	out := runLines(t, devSetup+
		`{"hsm":{"status":{},"factoryReset":{"confirm":"ERASE"}}}`+"\n"+
		`{"hsm":{}}`+"\n"+
		statusLine+"\n")
	if len(out) != 5 {
		t.Fatalf("%d reply lines, want 5: %q", len(out), out)
	}
	for _, line := range out[2:4] {
		if r := parseReply(t, line); r.Hsm == nil || r.Hsm.Error == nil || r.Hsm.Error.Code != "ERR_BAD_REQUEST" {
			t.Errorf("reply %s, want ERR_BAD_REQUEST", line)
		}
	}
	wantKeyIntact(t, out[4])
}

// padded is a request of exactly n bytes: req with whitespace inside its
// closing brace.
func padded(req string, n int) string {
	return req[:len(req)-1] + strings.Repeat(" ", n-len(req)) + "}"
}

// The cap counts every byte before the newline (a CR included). An over-long
// line is answered once and drained, so whatever follows the cap on that line
// never runs and the next line is served normally.
func TestLineCapIs16KiBAndTheStreamResynchronises(t *testing.T) {
	const ping = `{"ping":{}}`
	cases := []struct {
		name, line string
		tooLong    bool
	}{
		{"cap-1", padded(ping, maxLine-1), false},
		{"cap", padded(ping, maxLine), false},
		{"cap+1", padded(ping, maxLine+1), true},
		{"cap-1+CR", padded(ping, maxLine-1) + "\r", false},
		{"cap+CR", padded(ping, maxLine) + "\r", true},
		{"command-after-cap", strings.Repeat(" ", maxLine) + wipe, true},
		{"command-after-cap+1", strings.Repeat("x", maxLine+1) + wipe, true},
		{"several-caps", strings.Repeat("x", 5*maxLine+7) + wipe, true},
	}

	input := devSetup
	for _, tc := range cases {
		input += tc.line + "\n" + statusLine + "\n"
	}
	out := runLines(t, input, "--fixed-time", itoa(stateT))
	if len(out) != 2+2*len(cases) {
		t.Fatalf("%d reply lines, want %d", len(out), 2+2*len(cases))
	}
	for i, tc := range cases {
		got := out[2+2*i]
		r := parseReply(t, got)
		if tc.tooLong && (r.Error != errTooLong || r.Pong != nil || r.Hsm != nil) {
			t.Errorf("%s: reply %s, want %q", tc.name, got, errTooLong)
		}
		if !tc.tooLong && (r.Error != "" || r.Pong == nil) {
			t.Errorf("%s: reply %s, want pong", tc.name, got)
		}
		wantKeyIntact(t, out[3+2*i])
	}
}

func TestCRLFTerminatedRequestsAreServed(t *testing.T) {
	out := runLines(t, strings.ReplaceAll(devSetup, "\n", "\r\n")+statusLine+"\r\n")
	if len(out) != 3 {
		t.Fatalf("%d reply lines, want 3: %q", len(out), out)
	}
	wantKeyIntact(t, out[2])
}

// A request cut off before its newline, however complete it looks, is dropped.
func TestUnterminatedRequestIsNeverExecuted(t *testing.T) {
	state := filepath.Join(t.TempDir(), "flash.bin")
	if out := runLines(t, devSetup+wipe, "--state-file", state); len(out) != 2 {
		t.Fatalf("%d reply lines, want 2: %q", len(out), out)
	}
	out := runLines(t, statusLine+"\n", "--state-file", state)
	wantKeyIntact(t, out[0])
}
