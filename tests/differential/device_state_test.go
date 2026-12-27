// Trusted time and lock state: nothing is signed until the device is unlocked
// and has a time it accepts, also across reboots (the same --state-file).
package differential

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	stateT   = int64(1766700000)
	statePin = "482916"

	errNoSigner = "CA signer is not initialized; call LoadKeySigner first"
	errNoClock  = "device clock not set; send hsm.setTime first"
)

// startSim is newSession with simulator flags.
func startSim(t *testing.T, args ...string) *session {
	t.Helper()
	cmd := exec.Command(simBinary, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s := &session{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), t: t}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = stdin.Close()
			_ = cmd.Wait()
		}
	})
	return s
}

// powerOff ends the process, which saves the --state-file flash image.
func (s *session) powerOff() {
	s.t.Helper()
	if err := s.stdin.Close(); err != nil {
		s.t.Fatal(err)
	}
	if err := s.cmd.Wait(); err != nil {
		s.t.Fatalf("simulator did not exit cleanly: %v", err)
	}
}

func (s *session) status() map[string]any {
	s.t.Helper()
	return hsmBody(s.t, s.call(`{"hsm":{"status":{}}}`), "status")
}

func setTimeReq(unix int64) string {
	return `{"hsm":{"setTime":{"unixSeconds":` + itoa(unix) + `}}}`
}

// wantHsmError asserts a management error with the given code.
func wantHsmError(t *testing.T, resp map[string]any, code string) {
	t.Helper()
	hsm, _ := resp["hsm"].(map[string]any)
	e, _ := hsm["error"].(map[string]any)
	if e["code"] != code {
		t.Fatalf("reply = %v, want hsm error %s", resp, code)
	}
}

func signerLoaded(t *testing.T, s *session) bool {
	t.Helper()
	pong, _ := s.call(`{"ping":{}}`)["pong"].(map[string]any)
	loaded, ok := pong["signerLoaded"].(bool)
	if !ok {
		t.Fatalf("ping reply lacks signerLoaded: %v", pong)
	}
	return loaded
}

// wantNoSigner asserts the whole signer path is closed.
func wantNoSigner(t *testing.T, s *session, userKey string) {
	t.Helper()
	for name, req := range map[string]string{
		"signSshKey":            signReq(userKey, "k", []string{"a"}, "1h", nil, nil, nil),
		"loadKeySigner":         `{"loadKeySigner":{}}`,
		"loadKeySigner+secrets": `{"loadKeySigner":{"credentials":{"AccessKeyId":"x","SecretAccessKey":"` + statePin + `","Token":"x"}}}`,
	} {
		resp := s.call(req)
		if got := wantRefused(t, resp); got != errNoSigner {
			t.Errorf("%s: error = %q, want %q", name, got, errNoSigner)
		}
		if _, ok := resp["loadKeySigner"]; ok {
			t.Errorf("%s: reply also carries loadKeySigner: %v", name, resp)
		}
	}
	if signerLoaded(t, s) {
		t.Error("ping reports signerLoaded true")
	}
}

// anchoredAt asserts that the next certificate's window is built on now.
func anchoredAt(t *testing.T, s *session, caPub ssh.PublicKey, userKey string, now int64) {
	t.Helper()
	cert := certFor(t, s, caPub, signReq(userKey, "k", []string{"a"}, "1h", nil, nil, nil))
	if cert.ValidAfter != uint64(now-300) || cert.ValidBefore != uint64(now+3600) {
		t.Errorf("window = %d..%d, want %d..%d", cert.ValidAfter, cert.ValidBefore, now-300, now+3600)
	}
}

// publicKey returns the CA key, asserting getPublicKey yields exactly one
// authorized_keys line.
func publicKey(t *testing.T, s *session) ssh.PublicKey {
	t.Helper()
	line, _ := hsmBody(t, s.call(`{"hsm":{"getPublicKey":{}}}`), "getPublicKey")["publicKey"].(string)
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("public key is more than one line: %q", line)
	}
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(options) != 0 || len(rest) != 0 {
		t.Fatalf("public key %q: err=%v options=%q rest=%q", line, err, options, rest)
	}
	return pub
}

func unlock(t *testing.T, s *session) {
	t.Helper()
	if got := hsmBody(t, s.call(`{"hsm":{"unlock":{"pin":"`+statePin+`"}}}`), "unlock"); got["ok"] != true {
		t.Fatalf("unlock: %v", got)
	}
}

func TestNothingIsSignedUntilTheClockIsSet(t *testing.T) {
	s := newSession(t)
	hsmBody(t, s.call(`{"hsm":{"init":{"mode":"dev"}}}`), "init")
	hsmBody(t, s.call(`{"hsm":{"generateKey":{}}}`), "generateKey")
	caPub := publicKey(t, s)
	key := ed25519Key(t)

	req := signReq(key, "k", []string{"a"}, "1h", nil, nil, nil)
	if got := wantRefused(t, s.call(req)); got != errNoClock {
		t.Errorf("error = %q, want %q", got, errNoClock)
	}
	if signerLoaded(t, s) {
		t.Error("ping reports signerLoaded with no clock")
	}
	// An implausible first value does not count as setting the clock.
	wantHsmError(t, s.call(setTimeReq(0)), "ERR_BAD_REQUEST")
	if got := wantRefused(t, s.call(req)); got != errNoClock {
		t.Errorf("error = %q, want %q", got, errNoClock)
	}

	hsmBody(t, s.call(setTimeReq(stateT)), "setTime")
	if !signerLoaded(t, s) {
		t.Error("ping reports no signer after setTime")
	}
	anchoredAt(t, s, caPub, key, stateT)
}

func TestSetTimeBeyondDriftDoesNotMoveTheCertificateWindow(t *testing.T) {
	s, caPub := provisionDev(t, stateT)
	key := ed25519Key(t)
	for _, unix := range []int64{stateT + 901, stateT - 901, stateT + 365*86400, 0, -1} {
		wantHsmError(t, s.call(setTimeReq(unix)), "ERR_BAD_REQUEST")
		anchoredAt(t, s, caPub, key, stateT)
	}
	hsmBody(t, s.call(setTimeReq(stateT+900)), "setTime")
	anchoredAt(t, s, caPub, key, stateT+900)
}

// bootedOnce leaves a dev device with a key and a persisted time floor of
// stateT, and returns its state file and CA key.
func bootedOnce(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	state := filepath.Join(t.TempDir(), "flash.bin")
	s := startSim(t, "--state-file", state, "--fixed-time", itoa(stateT))
	hsmBody(t, s.call(`{"hsm":{"init":{"mode":"dev"}}}`), "init")
	hsmBody(t, s.call(`{"hsm":{"generateKey":{}}}`), "generateKey")
	caPub := publicKey(t, s)
	s.powerOff()
	return state, caPub
}

func TestAfterRebootTheFirstTimeMustBeNearThePersistedFloor(t *testing.T) {
	state, caPub := bootedOnce(t)
	key := ed25519Key(t)
	req := signReq(key, "k", []string{"a"}, "1h", nil, nil, nil)

	s := startSim(t, "--state-file", state)
	if got := wantRefused(t, s.call(req)); got != errNoClock {
		t.Errorf("before setTime: error = %q, want %q", got, errNoClock)
	}
	for _, unix := range []int64{stateT + 10*365*86400, stateT + 901, stateT - 901, 0} {
		wantHsmError(t, s.call(setTimeReq(unix)), "ERR_BAD_REQUEST")
		if st := s.status(); st["clockSet"] != false {
			t.Fatalf("setTime %d was refused but set the clock: %v", unix, st)
		}
		if got := wantRefused(t, s.call(req)); got != errNoClock {
			t.Errorf("after refused setTime %d: error = %q, want %q", unix, got, errNoClock)
		}
	}
	hsmBody(t, s.call(setTimeReq(stateT+600)), "setTime")
	anchoredAt(t, s, caPub, key, stateT+600)
}

func TestAfterRebootATimeExactlyAtTheDriftLimitIsAccepted(t *testing.T) {
	for _, delta := range []int64{900, -900} {
		state, caPub := bootedOnce(t)
		s := startSim(t, "--state-file", state)
		hsmBody(t, s.call(setTimeReq(stateT+delta)), "setTime")
		anchoredAt(t, s, caPub, ed25519Key(t), stateT+delta)
	}
}

// bootProd provisions a prod device with the given retry budget and returns the
// running session and its state file.
func bootProd(t *testing.T, maxRetries int, wipe bool) (*session, string) {
	t.Helper()
	state := filepath.Join(t.TempDir(), "flash.bin")
	s := startSim(t, "--state-file", state, "--fixed-time", itoa(stateT))
	req := `{"hsm":{"init":{"mode":"prod","pin":"` + statePin + `","maxRetries":` +
		itoa(int64(maxRetries)) + `,"wipeOnLockout":` + map[bool]string{true: "true", false: "false"}[wipe] + `}}}`
	hsmBody(t, s.call(req), "init")
	return s, state
}

func TestProductionDeviceSignsOnlyBetweenUnlockAndLock(t *testing.T) {
	s, state := bootProd(t, 3, false)
	key := ed25519Key(t)

	caPub := publicKey(t, s) // readable while locked
	same := func(s *session) {
		t.Helper()
		if got := publicKey(t, s); string(got.Marshal()) != string(caPub.Marshal()) {
			t.Error("getPublicKey changed")
		}
	}
	wantNoSigner(t, s, key)

	unlock(t, s)
	if !signerLoaded(t, s) {
		t.Error("ping reports no signer after unlock")
	}
	if got := s.call(`{"loadKeySigner":{}}`); got["error"] != nil {
		t.Errorf("loadKeySigner after unlock: %v", got)
	}
	// certFor checks that SignatureKey is the key read while locked.
	anchoredAt(t, s, caPub, key, stateT)

	hsmBody(t, s.call(`{"hsm":{"lock":{}}}`), "lock")
	wantNoSigner(t, s, key)
	same(s)

	// Power off while unlocked: the unlock must not survive.
	unlock(t, s)
	anchoredAt(t, s, caPub, key, stateT)
	s.powerOff()

	s = startSim(t, "--state-file", state, "--fixed-time", itoa(stateT))
	if st := s.status(); st["state"] != "prodLocked" || st["unlocked"] != false {
		t.Errorf("after reboot: %v", st)
	}
	wantNoSigner(t, s, key)
	same(s)
	unlock(t, s)
	anchoredAt(t, s, caPub, key, stateT)
}

// The simulator's clock stands still, so the PIN backoff never expires here:
// this stops at the first wrong guess.
func TestWrongPinDoesNotOpenTheSigner(t *testing.T) {
	s, _ := bootProd(t, 3, false)
	key := ed25519Key(t)
	wantHsmError(t, s.call(`{"hsm":{"unlock":{"pin":"000000"}}}`), "ERR_BAD_PIN")
	wantNoSigner(t, s, key)
	wantHsmError(t, s.call(`{"hsm":{"unlock":{"pin":"`+statePin+`"}}}`), "ERR_BUSY")
	wantNoSigner(t, s, key)
}

func TestLockedOutDeviceNeverSignsAgain(t *testing.T) {
	for name, wipe := range map[string]bool{"key-kept": false, "wipe-on-lockout": true} {
		t.Run(name, func(t *testing.T) {
			s, state := bootProd(t, 1, wipe)
			key := ed25519Key(t)
			caPub := publicKey(t, s)
			wantHsmError(t, s.call(`{"hsm":{"unlock":{"pin":"000000"}}}`), "ERR_LOCKED_OUT")

			check := func(s *session) {
				t.Helper()
				wantHsmError(t, s.call(`{"hsm":{"unlock":{"pin":"`+statePin+`"}}}`), "ERR_LOCKED_OUT")
				wantNoSigner(t, s, key)
				if st := s.status(); st["state"] != "lockedOut" || st["keyPresent"] != !wipe {
					t.Errorf("status = %v", st)
				}
				if wipe {
					wantHsmError(t, s.call(`{"hsm":{"getPublicKey":{}}}`), "ERR_NO_KEY")
				} else if got := publicKey(t, s); string(got.Marshal()) != string(caPub.Marshal()) {
					t.Error("getPublicKey changed")
				}
			}
			check(s)
			s.powerOff()
			check(startSim(t, "--state-file", state, "--fixed-time", itoa(stateT)))
		})
	}
}

func TestUnprovisionedDeviceHasNoSigner(t *testing.T) {
	s := startSim(t, "--fixed-time", itoa(stateT))
	key := ed25519Key(t)
	wantNoSigner(t, s, key)
	hsmBody(t, s.call(`{"hsm":{"init":{"mode":"dev"}}}`), "init")
	wantNoSigner(t, s, key) // initialised, no key yet
	wantHsmError(t, s.call(`{"hsm":{"getPublicKey":{}}}`), "ERR_NO_KEY")
}
