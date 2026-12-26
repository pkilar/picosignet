package cli

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// hostile holds what a device or bridge could use to repaint a terminal, set
// its clipboard, reorder text or forge a line.
const hostile = "A\x1b[31m\x1b]52;c;Zm9v\a\U0000009b2J\U0000202e\U00002066\r\nFORGED: yes\x00B\x7f"

// serveDevice starts a unix server that answers each request line with
// handler's reply and records the requests.
func serveDevice(t *testing.T, handler func(req string) string) (sock string, requests func() []string) {
	t.Helper()
	sock = filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				req := strings.TrimSuffix(line, "\n")
				mu.Lock()
				seen = append(seen, req)
				mu.Unlock()
				_, _ = io.WriteString(c, handler(req)+"\n")
			}()
		}
	}()
	return sock, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func jsonLine(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hsmLine(t *testing.T, member string, body any) string {
	t.Helper()
	return jsonLine(t, map[string]any{"hsm": map[string]any{member: body}})
}

// captureOutput runs fn and returns what it wrote to stdout and, separately,
// to stderr and the log.
func captureOutput(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	redirect := func() (*os.File, func() string) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan []byte)
		go func() {
			b, _ := io.ReadAll(r)
			done <- b
		}()
		return w, func() string {
			_ = w.Close()
			return string(<-done)
		}
	}
	outW, outDone := redirect()
	errW, errDone := redirect()
	origOut, origErr, origLog := os.Stdout, os.Stderr, log.Writer()
	os.Stdout, os.Stderr = outW, errW
	log.SetOutput(errW)
	func() {
		defer func() {
			os.Stdout, os.Stderr = origOut, origErr
			log.SetOutput(origLog)
		}()
		fn()
	}()
	return outDone(), errDone()
}

// runCLI runs one command line against the fake device at sock.
func runCLI(t *testing.T, sock string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	full := append([]string{args[0], "--bridge", "unix:" + sock, "--timeout", "5s"}, args[1:]...)
	stdout, stderr = captureOutput(t, func() { code = Run(full) })
	return code, stdout, stderr
}

// assertTerminalSafe fails on any control or bidirectional character other
// than the newlines that end lines, and requires that many lines.
func assertTerminalSafe(t *testing.T, what, s string, lines int) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Errorf("%s is not valid UTF-8: %q", what, s)
	}
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || isBidiControl(r) || r == 0x2028 || r == 0x2029) {
			t.Errorf("%s holds raw %U: %q", what, r, s)
			break
		}
	}
	if n := strings.Count(s, "\n"); n != lines {
		t.Errorf("%s has %d lines, want %d: %q", what, n, lines, s)
	}
}

func TestStatusFieldsCannotInjectIntoTheTerminal(t *testing.T) {
	for _, field := range []string{"state", "mode", "keyType", "fwVersion", "serial"} {
		t.Run(field, func(t *testing.T) {
			status := map[string]any{"state": "x", "mode": "x", "keyType": "x", "fwVersion": "x", "serial": "x"}
			status[field] = hostile
			reply := hsmLine(t, "status", status)
			sock, _ := serveDevice(t, func(string) string { return reply })
			code, stdout, stderr := runCLI(t, sock, "status")
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			assertTerminalSafe(t, "stdout", stdout, 13)
		})
	}
}

func TestInitAndSelfTestFieldsCannotInjectIntoTheTerminal(t *testing.T) {
	sock, _ := serveDevice(t, func(string) string {
		return hsmLine(t, "init", map[string]any{"ok": true, "mode": hostile})
	})
	code, stdout, stderr := runCLI(t, sock, "init", "--dev")
	if code != 0 || stderr != "" {
		t.Fatalf("init: exit %d, stderr %q", code, stderr)
	}
	assertTerminalSafe(t, "init stdout", stdout, 1)

	tests := map[string]any{}
	for _, k := range []string{"p384Kat", "sha2Kat", "aeadKat", "drbgHealth", "flashCrc", "otpSecret"} {
		tests[k] = hostile
	}
	sock, _ = serveDevice(t, func(string) string {
		return hsmLine(t, "selfTest", map[string]any{"ok": false, "tests": tests})
	})
	code, stdout, stderr = runCLI(t, sock, "self-test")
	if code != 1 {
		t.Fatalf("self-test: exit %d", code)
	}
	assertTerminalSafe(t, "self-test stdout", stdout, 1)
	assertTerminalSafe(t, "self-test stderr", stderr, 1)
}

// Every way a command can report a device or bridge string as an error.
func TestDeviceErrorTextCannotInjectIntoTheTerminal(t *testing.T) {
	// Characters JSON allows unescaped inside a string.
	const rawInJSON = "\x7f\U0000009b\U0000202e\U00002028"
	for name, reply := range map[string]string{
		"signer error":  jsonLine(t, map[string]any{"error": hostile}),
		"not JSON":      "\x1b[2J\x1b]52;c;Zm9v\a\rFORGED" + rawInJSON,
		"no hsm body":   `{"x":"` + rawInJSON + `"}`,
		"hsm error":     hsmLine(t, "error", map[string]any{"code": hostile, "message": hostile}),
		"PIN rejection": hsmLine(t, "error", map[string]any{"code": hostile, "message": hostile, "remainingAttempts": 3}),
	} {
		t.Run(name, func(t *testing.T) {
			sock, _ := serveDevice(t, func(string) string { return reply })
			code, stdout, stderr := runCLI(t, sock, "status")
			if code != 1 || stdout != "" {
				t.Fatalf("exit %d, stdout %q", code, stdout)
			}
			assertTerminalSafe(t, "stderr", stderr, 1)
		})
	}
}

func TestSelfTestSigningErrorsCannotInjectIntoTheTerminal(t *testing.T) {
	ca := testKeyLine(t)
	sock, requests := serveDevice(t, func(req string) string {
		switch {
		case strings.Contains(req, `"selfTest"`):
			return hsmLine(t, "selfTest", map[string]any{"ok": true})
		case strings.Contains(req, `"getPublicKey"`):
			return hsmLine(t, "getPublicKey", map[string]any{"publicKey": ca})
		case strings.Contains(req, `"setTime"`):
			return hsmLine(t, "setTime", map[string]any{"ok": true})
		}
		return jsonLine(t, map[string]any{"error": hostile})
	})
	code, _, stderr := runCLI(t, sock, "self-test")
	// The status check, selfTest, getPublicKey, setTime and the signature.
	if code != 1 || len(requests()) != 5 {
		t.Fatalf("exit %d after %d requests: %q", code, len(requests()), stderr)
	}
	assertTerminalSafe(t, "stderr", stderr, 1)

	// And the certificate contents it quotes back.
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ca))
	if err != nil {
		t.Fatal(err)
	}
	for name, cert := range map[string]*ssh.Certificate{
		"key id":     {Key: key, CertType: ssh.UserCert, KeyId: hostile, ValidPrincipals: []string{"p"}},
		"principals": {Key: key, CertType: ssh.UserCert, KeyId: "id", ValidPrincipals: []string{hostile, hostile}},
	} {
		err := checkSelfTestCert(cert, key, "id", []string{"p"})
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		assertTerminalSafe(t, name, err.Error(), 0)
	}
}

// The printed key is redirected into TrustedUserCAKeys and authorized_keys, so
// it is one line holding one key, or nothing at all.
func TestPublicKeyOutputCannotAddASecondEntry(t *testing.T) {
	good, other := testKeyLine(t), testKeyLine(t)
	for name, suffix := range map[string]string{
		"LF":             "\n" + other,
		"CR":             "\r" + other,
		"CRLF":           "\r\ncert-authority " + other,
		"LF in comment":  " ca\n" + other,
		"vertical tab":   " ca\v" + other,
		"form feed":      " ca\f" + other,
		"line separator": " ca\U00002028" + other,
		"next line":      " ca\U00000085" + other,
		"NUL":            " ca\x00" + other,
		"escape":         " \x1b[2K\x1b[1A",
		"bidi":           " \U0000202eca",
		"hostile":        " " + hostile,
	} {
		for _, cmd := range []string{"pubkey", "generate-key"} {
			t.Run(cmd+"/"+name, func(t *testing.T) {
				member := map[string]string{"pubkey": "getPublicKey", "generate-key": "generateKey"}[cmd]
				reply := hsmLine(t, member, map[string]any{"ok": true, "publicKey": good + suffix})
				sock, _ := serveDevice(t, func(string) string { return reply })
				code, stdout, stderr := runCLI(t, sock, cmd)
				if code == 0 {
					if stdout != good+"\n" {
						t.Errorf("stdout = %q, want only the device's first key", stdout)
					}
					return
				}
				if stdout != "" {
					t.Errorf("failed, but printed %q", stdout)
				}
				assertTerminalSafe(t, "stderr", stderr, 1)
			})
		}
	}
}

// requireNoTTY skips a test that feeds the non-interactive PIN reader when
// stdin is a terminal.
func requireNoTTY(t *testing.T) {
	t.Helper()
	if term.IsTerminal(int(syscall.Stdin)) {
		t.Skip("stdin is a terminal")
	}
}

// pipeStdin makes input the process's whole standard input for one test.
func pipeStdin(t *testing.T, input string) {
	t.Helper()
	requireNoTTY(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, input); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	origIn, origPiped := os.Stdin, pipedStdin
	os.Stdin, pipedStdin = r, nil
	t.Cleanup(func() {
		os.Stdin, pipedStdin = origIn, origPiped
		_ = r.Close()
	})
}

const prodStatus = `{"hsm":{"status":{"state":"prodReady","mode":"prod","keyPresent":true}}}`

// destructiveDevice is a provisioned prod device that accepts everything.
func destructiveDevice(req string) string {
	if strings.Contains(req, `"status"`) {
		return prodStatus
	}
	return `{"hsm":{"factoryReset":{"ok":true},"generateKey":{"ok":true}}}`
}

// A script that pipes only a PIN has not confirmed anything: nothing
// destructive is sent.
func TestPipedPINDoesNotConfirmDestructiveCommands(t *testing.T) {
	for _, input := range []string{"", "hunter2-PIN\n", "erase\nhunter2-PIN\n", "yes\nERASE\nREPLACE\n", "\nERASE\n"} {
		for _, args := range [][]string{{"factory-reset"}, {"generate-key", "--force"}} {
			t.Run(args[0]+" "+strings.ReplaceAll(input, "\n", "|"), func(t *testing.T) {
				pipeStdin(t, input)
				sock, requests := serveDevice(t, destructiveDevice)
				code, _, stderr := runCLI(t, sock, args...)
				if code != 1 || !strings.Contains(stderr, "aborted") {
					t.Fatalf("exit %d, stderr %q", code, stderr)
				}
				for _, r := range requests() {
					if !strings.Contains(r, `"status"`) {
						t.Errorf("sent %s without confirmation", r)
					}
				}
			})
		}
	}
}

// The confirmation consumes its own line, so the PIN comes from the next one.
func TestConfirmationWordIsNotUsedAsThePIN(t *testing.T) {
	pipeStdin(t, "ERASE\nhunter2-PIN\n")
	sock, requests := serveDevice(t, destructiveDevice)
	if code, _, stderr := runCLI(t, sock, "factory-reset"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	got := lastRequest(t, requests())
	if want := `{"hsm":{"factoryReset":{"confirm":"ERASE","pin":"hunter2-PIN"}}}`; got != want {
		t.Errorf("sent %s, want %s", got, want)
	}
}

func TestPINsAreNeverPrintedOrLogged(t *testing.T) {
	const oldPIN, newPIN, typoPIN = "old-s3cr3t-PIN", "new-s3cr3t-PIN", "typo-s3cr3t-PIN"
	refuse := `{"hsm":{"error":{"code":"badPin","message":"wrong PIN","remainingAttempts":2}}}`
	for _, tc := range []struct {
		name  string
		args  []string
		stdin string
		reply string // to everything but status
		sends bool
	}{
		{"init", []string{"init", "--prod"}, newPIN + "\n" + newPIN + "\n", `{"hsm":{"init":{"ok":true,"mode":"prod"}}}`, true},
		{"init mismatch", []string{"init", "--prod"}, newPIN + "\n" + typoPIN + "\n", refuse, false},
		{"unlock", []string{"unlock"}, oldPIN + "\n", `{"hsm":{"unlock":{"ok":true}}}`, true},
		{"unlock refused", []string{"unlock"}, oldPIN + "\n", refuse, true},
		{"unlock garbled reply", []string{"unlock"}, oldPIN + "\n", "garbage", true},
		{"change-pin", []string{"change-pin"}, oldPIN + "\n" + newPIN + "\n" + newPIN + "\n", refuse, true},
		{"change-pin mismatch", []string{"change-pin"}, oldPIN + "\n" + newPIN + "\n" + typoPIN + "\n", refuse, false},
		{"factory-reset", []string{"factory-reset", "--yes"}, oldPIN + "\n", refuse, true},
		{"reboot-bootloader", []string{"reboot-bootloader"}, oldPIN + "\n", refuse, true},
		{"generate-key", []string{"generate-key", "--force", "--yes"}, oldPIN + "\n", refuse, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeStdin(t, tc.stdin)
			sock, requests := serveDevice(t, func(req string) string {
				if strings.Contains(req, `"status"`) {
					return prodStatus
				}
				return tc.reply
			})
			_, stdout, stderr := runCLI(t, sock, tc.args...)
			if all := stdout + stderr; strings.Contains(all, "s3cr3t") {
				t.Errorf("PIN in output: %q", all)
			}
			sent := strings.Contains(strings.Join(requests(), "\n"), "s3cr3t")
			if sent != tc.sends {
				t.Errorf("PIN sent to device = %t, want %t: %q", sent, tc.sends, requests())
			}
		})
	}
}

// Choosing a bridge on another host says that PINs will cross the network in
// the clear; a local one does not.
func TestRemoteTCPBridgeWarnsAboutCleartextPINs(t *testing.T) {
	for spec, warns := range map[string]bool{
		"tcp:192.0.2.10:7000":      true,
		"tcp:hsm.example.net:7000": true,
		"tcp:[2001:db8::1]:7000":   true,
		"tcp:127.0.0.1:7000":       false,
		"tcp:[::1]:7000":           false,
		"unix:/run/x.sock":         false,
	} {
		_, stderr := captureOutput(t, func() {
			// Opening a bridge connects nowhere until the first request.
			if _, err := openDevice(&commonFlags{bridge: spec}); err != nil {
				t.Errorf("%s: %v", spec, err)
			}
		})
		if got := strings.Contains(stderr, "cross the network unencrypted"); got != warns {
			t.Errorf("%s: warned = %t, want %t (%q)", spec, got, warns, stderr)
		}
	}
}
func TestInitRefusesArgumentsItWouldIgnore(t *testing.T) {
	for _, args := range [][]string{
		{"init"},
		{"init", "--dev", "--prod"},
		{"init", "--dev=false"},
		{"init", "--prod=false"},
		{"init", "--max-retries", "3"},
		{"init", "--wipe-on-lockout"},
		{"init", "--dev", "--max-retries", "3"},
		{"init", "--dev", "--max-retries=10"},
		{"init", "--dev", "--wipe-on-lockout=false"},
		{"init", "-dev", "-wipe-on-lockout"},
		{"init", "prod"},
		{"init", "dev"},
		{"init", "--", "--prod"},
		{"init", "x", "--prod"},
		{"init", "--dev", "prod"},
		{"init", "--dev", "--", "--prod"},
		{"init", "--prod", "x", "--wipe-on-lockout"},
		{"init", "--dev", ""},
		{"init", "--dev", "-"},
	} {
		pipeStdin(t, "pin1234\npin1234\n")
		sock, requests := serveDevice(t, func(string) string { return `{"hsm":{"init":{"ok":true,"mode":"dev"}}}` })
		if code, _, _ := runCLI(t, sock, args...); code == 0 || len(requests()) != 0 {
			t.Errorf("%q: exit %d, sent %q", args, code, requests())
		}
	}
}

func TestInitSendsTheModeAskedForAndPrintsTheModeReported(t *testing.T) {
	for _, tc := range []struct {
		args []string
		mode string
		want string
	}{
		{[]string{"init", "--dev"}, "dev", `{"hsm":{"init":{"mode":"dev"}}}`},
		{[]string{"init", "--dev", "--prod=false"}, "dev", `{"hsm":{"init":{"mode":"dev"}}}`},
		{[]string{"init", "--prod"}, "prod", `{"hsm":{"init":{"mode":"prod","pin":"pin1234","maxRetries":10,"wipeOnLockout":false}}}`},
		{[]string{"init", "--prod", "--max-retries", "3", "--wipe-on-lockout"}, "prod",
			`{"hsm":{"init":{"mode":"prod","pin":"pin1234","maxRetries":3,"wipeOnLockout":true}}}`},
	} {
		pipeStdin(t, "pin1234\npin1234\n")
		sock, requests := serveDevice(t, func(string) string {
			return hsmLine(t, "init", map[string]any{"ok": true, "mode": tc.mode})
		})
		code, stdout, stderr := runCLI(t, sock, tc.args...)
		if code != 0 || stdout != "initialized in "+tc.mode+" mode\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tc.args, code, stdout, stderr)
		}
		if got := lastRequest(t, requests()); got != tc.want {
			t.Errorf("%q sent %s, want %s", tc.args, got, tc.want)
		}
	}
}

// No subcommand silently drops an argument, and with it every flag behind it.
func TestSubcommandsRejectPositionalArgs(t *testing.T) {
	for _, args := range [][]string{
		{"generate-key", "force"}, {"pubkey", "x"}, {"unlock", "1234"}, {"lock", "extra", "--bridge", "unix:/x"},
		{"status", "x"}, {"set-time", "1700000000", "2"}, {"set-time", "1700000000", "--port", "/x"},
		{"change-pin", "old", "new"}, {"factory-reset", "now"}, {"factory-reset", "--yes", "x", "--physical-recovery"},
		{"self-test", "x"}, {"add-entropy"}, {"add-entropy", "ab", "cd"}, {"reboot-bootloader", "x"},
	} {
		pipeStdin(t, "ERASE\npin1\npin2\npin2\n")
		sock, requests := serveDevice(t, destructiveDevice)
		code, stdout, stderr := runCLI(t, sock, args...)
		if code != 1 || stdout != "" || len(requests()) != 0 {
			t.Errorf("%q: exit %d, stdout %q, sent %q", args, code, stdout, requests())
		}
		// The argument may be a PIN someone typed on the command line.
		if strings.Contains(stderr, "1234") {
			t.Errorf("%q: argument quoted back: %q", args, stderr)
		}
	}
}

// stateChanging lists every command that changes the device, with the reply
// member that has to confirm it.
var stateChanging = []struct {
	args    []string
	member  string
	success string
}{
	{[]string{"init", "--dev"}, "init", "initialized"},
	{[]string{"generate-key"}, "generateKey", "ssh-"},
	{[]string{"lock"}, "lock", "lock: ok"},
	{[]string{"unlock"}, "unlock", "unlocked"},
	{[]string{"set-time", "1700000000"}, "setTime", "clock set"},
	{[]string{"factory-reset", "--yes", "--physical-recovery"}, "factoryReset", "device erased"},
	{[]string{"change-pin"}, "changePin", "PIN changed"},
	{[]string{"add-entropy", "00ff"}, "addEntropy", "entropy mixed"},
	{[]string{"reboot-bootloader", "--physical-recovery"}, "rebootBootloader", "rebooting"},
}

func TestStateChangingCommandsRequireOk(t *testing.T) {
	for _, tc := range stateChanging {
		for name, reply := range map[string]string{
			"empty body":           `{"hsm":{}}`,
			"empty member":         `{"hsm":{"` + tc.member + `":{}}}`,
			"null member":          `{"hsm":{"` + tc.member + `":null}}`,
			"ok false":             `{"hsm":{"` + tc.member + `":{"ok":false,"publicKey":"x","mode":"dev"}}}`,
			"member in other case": `{"hsm":{"` + strings.ToUpper(tc.member) + `":{"ok":true}}}`,
			"other command":        `{"hsm":{"status":{"ok":true}}}`,
			"signer reply":         `{"pong":{"signerLoaded":true}}`,
		} {
			t.Run(tc.args[0]+"/"+name, func(t *testing.T) {
				pipeStdin(t, "pin1\npin2\npin2\n")
				sock, _ := serveDevice(t, func(string) string { return reply })
				code, stdout, stderr := runCLI(t, sock, tc.args...)
				if code == 0 || strings.Contains(stdout, tc.success) {
					t.Errorf("exit %d, stdout %q", code, stdout)
				}
				if !strings.Contains(stderr, tc.member) && !strings.Contains(stderr, "empty response") {
					t.Errorf("error does not name the command: %q", stderr)
				}
			})
		}
	}
}

func TestStateChangingCommandsSucceedWhenConfirmed(t *testing.T) {
	ca := testKeyLine(t)
	for _, tc := range stateChanging {
		t.Run(tc.args[0], func(t *testing.T) {
			pipeStdin(t, "pin1\npin2\npin2\n")
			reply := hsmLine(t, tc.member, map[string]any{"ok": true, "mode": "dev", "publicKey": ca})
			sock, _ := serveDevice(t, func(string) string { return reply })
			code, stdout, stderr := runCLI(t, sock, tc.args...)
			if code != 0 || !strings.Contains(stdout, tc.success) {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

// The self-test sets the clock, which has to be confirmed like any change.
func TestSelfTestRequiresTheClockToBeConfirmed(t *testing.T) {
	ca := testKeyLine(t)
	sock, requests := serveDevice(t, func(req string) string {
		switch {
		case strings.Contains(req, `"selfTest"`):
			return hsmLine(t, "selfTest", map[string]any{"ok": true})
		case strings.Contains(req, `"getPublicKey"`):
			return hsmLine(t, "getPublicKey", map[string]any{"publicKey": ca})
		}
		return `{"hsm":{}}`
	})
	code, _, stderr := runCLI(t, sock, "self-test")
	if code != 1 || !strings.Contains(stderr, "setTime") || strings.Contains(strings.Join(requests(), ""), "signSshKey") {
		t.Errorf("exit %d, stderr %q, sent %q", code, stderr, requests())
	}
}

// unparseableKey is an authorized_keys line naming an algorithm that x/crypto
// quotes back, raw, in its error.
func unparseableKey() string {
	const algo = "x\x1b[2J\nFORGED"
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(algo)))
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(blob, algo...))
}

func TestKeyParseErrorsAreEscaped(t *testing.T) {
	line, ca := unparseableKey(), testKeyLine(t)
	for _, tc := range []struct {
		cmd, bad string
	}{
		{"pubkey", "getPublicKey"},
		{"generate-key", "generateKey"},
		{"self-test", "getPublicKey"},
		{"self-test", "signSshKey"},
	} {
		sock, _ := serveDevice(t, func(req string) string {
			key := func(member string) string {
				if member == tc.bad {
					return line
				}
				return ca
			}
			switch {
			case strings.Contains(req, `"selfTest"`):
				return hsmLine(t, "selfTest", map[string]any{"ok": true})
			case strings.Contains(req, `"getPublicKey"`):
				return hsmLine(t, "getPublicKey", map[string]any{"publicKey": key("getPublicKey")})
			case strings.Contains(req, `"generateKey"`):
				return hsmLine(t, "generateKey", map[string]any{"ok": true, "publicKey": key("generateKey")})
			case strings.Contains(req, `"setTime"`):
				return hsmLine(t, "setTime", map[string]any{"ok": true})
			}
			return jsonLine(t, map[string]any{"signSshKey": map[string]any{"signed_key": key("signSshKey")}})
		})
		code, _, stderr := runCLI(t, sock, tc.cmd)
		if code != 1 || !strings.Contains(stderr, "FORGED") {
			t.Fatalf("%s: exit %d, stderr %q; want the parser's error", tc.cmd, code, stderr)
		}
		assertTerminalSafe(t, tc.cmd+" stderr", stderr, 1)
	}
}

const recoveryStatus = `{"hsm":{"status":{"state":"prodLocked","mode":"prod","keyPresent":true,"physicalRecovery":true}}}`

// Every command that talks to the device says so when the recovery strap was
// set at boot, and says nothing otherwise.
func TestCommandsWarnAboutThePhysicalRecoveryBoot(t *testing.T) {
	ca := testKeyLine(t)
	commands := [][]string{{"status"}, {"pubkey"}, {"self-test"}}
	for _, tc := range stateChanging {
		commands = append(commands, tc.args)
	}
	for _, recovery := range []bool{true, false} {
		status := recoveryStatus
		if !recovery {
			status = prodStatus
		}
		for _, args := range commands {
			pipeStdin(t, "pin1\npin2\npin2\n")
			sock, _ := serveDevice(t, func(req string) string {
				if strings.Contains(req, `"status"`) {
					return status
				}
				body := map[string]any{"ok": true, "mode": "dev", "publicKey": ca}
				members := map[string]any{}
				for _, m := range []string{"init", "generateKey", "getPublicKey", "lock", "unlock", "setTime", "factoryReset",
					"changePin", "addEntropy", "rebootBootloader", "selfTest"} {
					members[m] = body
				}
				return jsonLine(t, map[string]any{"hsm": members})
			})
			_, _, stderr := runCLI(t, sock, args...)
			if got := strings.Count(stderr, "physical-recovery strap set"); (recovery && got != 1) || (!recovery && got != 0) {
				t.Errorf("recovery=%t, %q: %d warnings: %q", recovery, args, got, stderr)
			}
		}
	}
}

func TestStatusShowsThePhysicalRecoveryState(t *testing.T) {
	for reply, want := range map[string]string{
		recoveryStatus: "recovery:     true\n",
		prodStatus:     "recovery:     false\n",
	} {
		sock, _ := serveDevice(t, func(string) string { return reply })
		code, stdout, _ := runCLI(t, sock, "status")
		if code != 0 || !strings.Contains(stdout, want) {
			t.Errorf("exit %d, stdout %q, want %q", code, stdout, want)
		}
	}
}

const legacyStatus = `{"hsm":{"status":{"state":"prodLocked","mode":"prod","keyPresent":true,"legacyRecords":true}}}`

// A device that still serves unauthenticated records says so, and every
// command passes the warning on once; a migrated device prints nothing.
func TestCommandsWarnAboutLegacyRecords(t *testing.T) {
	ca := testKeyLine(t)
	for _, legacy := range []bool{true, false} {
		status := prodStatus
		if legacy {
			status = legacyStatus
		}
		for _, args := range [][]string{{"status"}, {"pubkey"}, {"lock"}} {
			sock, _ := serveDevice(t, func(req string) string {
				if strings.Contains(req, `"status"`) {
					return status
				}
				body := map[string]any{"ok": true, "publicKey": ca}
				return jsonLine(t, map[string]any{"hsm": map[string]any{"getPublicKey": body, "lock": body}})
			})
			_, stdout, stderr := runCLI(t, sock, args...)
			if got := strings.Count(stderr, "not authenticated"); (legacy && got != 1) || (!legacy && got != 0) {
				t.Errorf("legacy=%t, %q: %d warnings: %q", legacy, args, got, stderr)
			}
			if want := "legacy recs:  " + strconv.FormatBool(legacy) + "\n"; args[0] == "status" && !strings.Contains(stdout, want) {
				t.Errorf("legacy=%t: status output %q lacks %q", legacy, stdout, want)
			}
		}
	}
}

// Errors are made safe where they are printed, whatever quoted the bytes: here
// an open failure that names its path as it is.
func TestErrorsAreEscapedWhereTheyArePrinted(t *testing.T) {
	var code int
	_, stderr := captureOutput(t, func() {
		code = Run([]string{"status", "--port", "/nonexistent/x\x1b[2J\r\nFORGED" + string(rune(0x202e))})
	})
	if code != 1 || !strings.Contains(stderr, "FORGED") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	assertTerminalSafe(t, "stderr", stderr, 1)
}

// A confirmation is the whole line: a word after it means the operator typed
// something else, and what follows must not be taken for the PIN.
func TestConfirmationMustBeTheWholeLine(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		input string
	}{
		{[]string{"factory-reset"}, "ERASE nothing\nhunter2-PIN\n"},
		{[]string{"factory-reset"}, "ERASEX\nhunter2-PIN\n"},
		{[]string{"factory-reset"}, "\nERASE\n"},
		{[]string{"generate-key", "--force"}, "REPLACE nothing\nhunter2-PIN\n"},
		{[]string{"generate-key", "--force"}, "replace\nhunter2-PIN\n"},
	} {
		pipeStdin(t, tc.input)
		sock, requests := serveDevice(t, destructiveDevice)
		if code, _, _ := runCLI(t, sock, tc.args...); code == 0 {
			t.Errorf("%q confirmed by %q; sent %q", tc.args, tc.input, requests())
		}
		for _, req := range requests() {
			if strings.Contains(req, "factoryReset") || strings.Contains(req, "generateKey") {
				t.Errorf("%q with %q sent %q", tc.args, tc.input, req)
			}
		}
	}
}
