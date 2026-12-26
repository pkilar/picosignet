// End-to-end checks of the audit fixes that the simulator can reach.
package differential

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestErrorRepliesStayBounded(t *testing.T) {
	s, _ := provisionDev(t, stateT)
	long := strings.Repeat("\xc3\xa9", 3300)
	name := strings.Repeat("k", 5000)
	key := ed25519Key(t)
	for what, req := range map[string]string{
		"validity":       signReq(key, "k", []string{"a"}, "1"+long, nil, nil, nil),
		"mistyped-field": `{"signSshKey":"` + strings.Repeat("\x7f", 6000) + `"}`,
		"collision-name": signReq(key, "k", []string{"a"}, "1h", map[string]string{name: ""}, map[string]string{name: ""}, nil),
		"unknown-field":  `{"hsm":{"status":{"` + name + `":1}}}`,
		"mistyped-time":  `{"hsm":{"setTime":{"unixSeconds":"` + long + `"}}}`,
	} {
		resp := s.call(req)
		msg, _ := resp["error"].(string)
		if hsm, ok := resp["hsm"].(map[string]any); ok {
			e, _ := hsm["error"].(map[string]any)
			msg, _ = e["message"].(string)
		}
		if msg == "" {
			t.Errorf("%s: not refused: %v", what, resp)
		}
		if len(msg) > 4096 {
			t.Errorf("%s: %d byte request drew a %d byte error", what, len(req), len(msg))
		}
	}
}

func TestTimeFloorExistsAfterFactoryResetInTheSameBoot(t *testing.T) {
	state := filepath.Join(t.TempDir(), "flash.bin")
	s := startSim(t, "--state-file", state, "--fixed-time", itoa(stateT))
	hsmBody(t, s.call(`{"hsm":{"init":{"mode":"dev"}}}`), "init")
	hsmBody(t, s.call(`{"hsm":{"factoryReset":{"confirm":"ERASE"}}}`), "factoryReset")
	if st := s.status(); st["clockSet"] != false {
		t.Errorf("clock survived the reset: %v", st)
	}
	hsmBody(t, s.call(`{"hsm":{"init":{"mode":"dev"}}}`), "init")
	hsmBody(t, s.call(setTimeReq(stateT+60)), "setTime")
	s.powerOff()

	s = startSim(t, "--state-file", state)
	wantHsmError(t, s.call(setTimeReq(stateT+50*365*86400)), "ERR_BAD_REQUEST")
}

// A first set at floor+900 followed by a resync at anchor+900 must not put the
// clock 1800 s ahead of the persisted floor.
func TestClockNeverLeadsTheFloorByMoreThanTheDriftLimit(t *testing.T) {
	state, _ := bootedOnce(t) // floor = T
	s := startSim(t, "--state-file", state)
	hsmBody(t, s.call(setTimeReq(stateT+900)), "setTime") // allowance spent, floor = T+900
	s.powerOff()

	s = startSim(t, "--state-file", state)
	hsmBody(t, s.call(setTimeReq(stateT+1800)), "setTime")
	wantHsmError(t, s.call(setTimeReq(stateT+2700)), "ERR_BAD_REQUEST")
}

func TestControlCharactersAreRefused(t *testing.T) {
	s, _ := provisionDev(t, stateT)
	key := ed25519Key(t)
	ok := []string{"a"}
	for _, bad := range []string{"root\x00", "a\nroot", "a\x1b[2J", "a\x7f"} {
		for field, req := range map[string]string{
			"principal":   signReq(key, "k", []string{bad}, "1h", nil, nil, nil),
			"key_id":      signReq(key, bad, ok, "1h", nil, nil, nil),
			"permission":  signReq(key, "k", ok, "1h", map[string]string{bad: ""}, nil, nil),
			"custom-name": signReq(key, "k", ok, "1h", nil, map[string]string{bad: ""}, nil),
			"crit-name":   signReq(key, "k", ok, "1h", nil, nil, map[string]string{bad: ""}),
		} {
			if resp := s.call(req); resp["error"] == nil {
				t.Errorf("%s %q was signed", field, bad)
			}
		}
	}
}

// The limits hold on the wire, and a request exactly at them is still signed.
func TestOversizedCertificateFieldsAreRefused(t *testing.T) {
	s, caPub := provisionDev(t, certNow)
	key := ed25519Key(t)
	x := func(n int) string { return strings.Repeat("x", n) }
	ok := []string{"a"}

	cert := certFor(t, s, caPub, signReq(key, x(256), []string{x(256)}, "1h",
		map[string]string{x(128): x(4096)}, nil, nil))
	if cert.KeyId != x(256) || len(cert.ValidPrincipals) != 1 || cert.Extensions[x(128)] != x(4096) {
		t.Error("certificate at the limits lost content")
	}

	for field, req := range map[string]string{
		"principal": signReq(key, "k", []string{x(257)}, "1h", nil, nil, nil),
		"key_id":    signReq(key, x(257), ok, "1h", nil, nil, nil),
		"validity":  signReq(key, "k", ok, strings.Repeat("0", 63)+"1h", nil, nil, nil),
		"name":      signReq(key, "k", ok, "1h", map[string]string{x(129): ""}, nil, nil),
		"value":     signReq(key, "k", ok, "1h", nil, nil, map[string]string{"force-command": x(4097)}),
		"nul-value": signReq(key, "k", ok, "1h", nil, nil, map[string]string{"force-command": "a\x00b"}),
	} {
		if msg := wantRefused(t, s.call(req)); !strings.HasPrefix(msg, "invalid request: ") || len(msg) > 128 {
			t.Errorf("%s: error = %q", field, msg)
		}
	}
}

func TestMisspelledRestrictionIsNotSilentlyDropped(t *testing.T) {
	s, _ := provisionDev(t, stateT)
	base := signReq(ed25519Key(t), "k", []string{"a"}, "1h", nil, nil, nil)
	for _, name := range []string{"criticalOptions", "Critical_Options", "critical_option"} {
		line := strings.Replace(base, `{"signSshKey":{`,
			`{"signSshKey":{"`+name+`":{"force-command":"/bin/true"},`, 1)
		want := `invalid request: unknown field "` + name + `"`
		if got := wantRefused(t, s.call(line)); got != want {
			t.Errorf("error = %q, want %q", got, want)
		}
	}
}

func TestMisspelledCommandFieldIsRefused(t *testing.T) {
	s := startSim(t)
	wantHsmError(t, s.call(`{"hsm":{"init":{"mode":"prod","pin":"482916","max_retries":1}}}`), "ERR_BAD_REQUEST")
	if st := s.status(); st["state"] != "uninitialized" {
		t.Errorf("a refused init provisioned the device: %v", st)
	}
}

func TestUnlockNeverAcceptsAWrongPin(t *testing.T) {
	s, _ := bootProd(t, 3, false)
	unlock(t, s)
	wantHsmError(t, s.call(`{"hsm":{"unlock":{"pin":"000000"}}}`), "ERR_BAD_PIN")
	if got := s.status()["retryRemaining"]; got != float64(2) {
		t.Errorf("retryRemaining = %v, want 2", got)
	}
}

// With the strap held at boot the device is for recovery only.
func TestRecoveryBootNeitherUnlocksNorSigns(t *testing.T) {
	s, state := bootProd(t, 3, false)
	if got := s.status()["physicalRecovery"]; got != false {
		t.Errorf("physicalRecovery = %v without the strap", got)
	}
	s.powerOff()

	s = startSim(t, "--state-file", state, "--physical-recovery", "--fixed-time", itoa(stateT))
	if got := s.status()["physicalRecovery"]; got != true {
		t.Errorf("physicalRecovery = %v with the strap", got)
	}
	wantHsmError(t, s.call(`{"hsm":{"unlock":{"pin":"`+statePin+`"}}}`), "ERR_RECOVERY_BOOT")
	wantNoSigner(t, s, ed25519Key(t))
	if got := s.status()["retryRemaining"]; got != float64(3) {
		t.Errorf("retryRemaining = %v, want an untouched budget", got)
	}
	hsmBody(t, s.call(`{"hsm":{"factoryReset":{"confirm":"ERASE"}}}`), "factoryReset")
}

func TestRecoveryBootLoadsNoDevSigner(t *testing.T) {
	state, caPub := bootedOnce(t)
	s := startSim(t, "--state-file", state, "--physical-recovery", "--fixed-time", itoa(stateT))
	wantNoSigner(t, s, ed25519Key(t))
	// The stored key is still there, and signs again without the strap.
	if string(publicKey(t, s).Marshal()) != string(caPub.Marshal()) {
		t.Error("recovery boot changed the CA key")
	}
	s.powerOff()

	s = startSim(t, "--state-file", state, "--fixed-time", itoa(stateT))
	if !signerLoaded(t, s) {
		t.Error("signer not loaded after a normal boot")
	}
}
