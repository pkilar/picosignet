package differential

// The key record is revoked by its replacement: after changePin or a rotation
// no older copy of it may be left to fall back to, whatever happens to either
// flash sector. Damage is applied to the --state-file image.

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	sectorLen = 4096
	// Offsets of the key record's sectors in the image.
	keyAOffset = 4 * sectorLen
	keyBOffset = 5 * sectorLen
	newPin     = "730164"
)

func readState(t *testing.T, path string) []byte {
	t.Helper()
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func writeState(t *testing.T, img []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "flash.bin")
	if err := os.WriteFile(path, img, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// keyCopyLost returns the image with each key sector erased, then damaged by
// one flipped bit.
func keyCopyLost(img []byte) map[string][]byte {
	out := map[string][]byte{}
	for name, off := range map[string]int{"KEY_A": keyAOffset, "KEY_B": keyBOffset} {
		erased := bytes.Clone(img)
		copy(erased[off:off+sectorLen], bytes.Repeat([]byte{0xff}, sectorLen))
		out[name+" erased"] = erased
		damaged := bytes.Clone(img)
		damaged[off+40] ^= 0x01
		out[name+" damaged"] = damaged
	}
	return out
}

// sameRecordInBoth reports whether both key sectors hold a record with one
// payload.
func sameRecordInBoth(img []byte) bool {
	payload := func(off int) []byte {
		sector := img[off : off+sectorLen]
		end := 12 + int(binary.BigEndian.Uint16(sector[10:12]))
		if !bytes.HasPrefix(sector, []byte("UHSM")) || end+4 > sectorLen {
			return nil
		}
		return sector[12:end]
	}
	a := payload(keyAOffset)
	return a != nil && bytes.Equal(a, payload(keyBOffset))
}

func unlockReq(pin string) string { return `{"hsm":{"unlock":{"pin":"` + pin + `"}}}` }

func changePinReq(current, next string) string {
	return `{"hsm":{"changePin":{"currentPin":"` + current + `","newPin":"` + next + `"}}}`
}

// wantPinInForce requires that pin opens the device, and that the refused one
// does not and costs an attempt.
func wantPinInForce(t *testing.T, s *session, pin, refused string) {
	t.Helper()
	hsmBody(t, s.call(unlockReq(pin)), "unlock")
	wantHsmError(t, s.call(unlockReq(refused)), "ERR_BAD_PIN")
	if got := s.status()["retryRemaining"]; got != float64(2) {
		t.Errorf("retryRemaining after a wrong PIN = %v, want 2", got)
	}
	s.powerOff()
}

func TestOldPinNeverWorksAgainAfterChangePin(t *testing.T) {
	for _, unlockFirst := range []bool{false, true} {
		s, state := bootProd(t, 3, false)
		if unlockFirst {
			unlock(t, s)
		}
		ca := publicKey(t, s)
		hsmBody(t, s.call(changePinReq(statePin, newPin)), "changePin")
		s.powerOff()
		img := readState(t, state)
		if !sameRecordInBoth(img) {
			t.Error("changePin left the key sectors unequal")
		}
		for name, damaged := range keyCopyLost(img) {
			path := writeState(t, damaged)
			d := startSim(t, "--state-file", path)
			if got := publicKey(t, d); !bytes.Equal(got.Marshal(), ca.Marshal()) {
				t.Errorf("%s: the public key changed", name)
			}
			wantPinInForce(t, d, newPin, statePin)
			if !sameRecordInBoth(readState(t, path)) {
				t.Errorf("%s: not repaired by the boot", name)
			}
		}
	}
}

func TestReplacedCAKeyNeverComesBack(t *testing.T) {
	for _, mode := range []string{"dev", "prod"} {
		var state string
		var s *session
		if mode == "dev" {
			state, _ = bootedOnce(t)
			// The simulator's RNG is deterministic: a different seed, or the
			// "new" key is the old one again.
			s = startSim(t, "--state-file", state, "--deterministic-rng", "02")
		} else {
			var first *session
			first, state = bootProd(t, 3, false)
			first.powerOff()
			s = startSim(t, "--state-file", state, "--deterministic-rng", "02")
			unlock(t, s)
		}
		old := publicKey(t, s)
		hsmBody(t, s.call(`{"hsm":{"generateKey":{"force":true,"pin":"`+statePin+`"}}}`), "generateKey")
		rotated := publicKey(t, s)
		if bytes.Equal(rotated.Marshal(), old.Marshal()) {
			t.Fatalf("%s: rotation produced the same key", mode)
		}
		s.powerOff()
		for name, damaged := range keyCopyLost(readState(t, state)) {
			d := startSim(t, "--state-file", writeState(t, damaged))
			if got := publicKey(t, d); !bytes.Equal(got.Marshal(), rotated.Marshal()) {
				t.Errorf("%s, %s: the rotated key is not the one served", mode, name)
			}
			d.powerOff()
		}
	}
}

func TestProdInitLeavesTheKeyInBothSectors(t *testing.T) {
	s, state := bootProd(t, 3, false)
	ca := publicKey(t, s)
	s.powerOff()
	img := readState(t, state)
	if !sameRecordInBoth(img) {
		t.Fatal("init left the key sectors unequal")
	}
	for name, damaged := range keyCopyLost(img) {
		d := startSim(t, "--state-file", writeState(t, damaged))
		if got := publicKey(t, d); !bytes.Equal(got.Marshal(), ca.Marshal()) {
			t.Errorf("%s: the public key changed", name)
		}
		unlock(t, d)
		d.powerOff()
	}
}

// reseq rewrites every record whose payload contains needle with seq =
// 0xFFFFFFFF and a matching tag.
func reseq(t *testing.T, img, needle []byte) int {
	t.Helper()
	n := 0
	for off := 0; off+sectorLen <= len(img); off += sectorLen {
		sector := img[off : off+sectorLen]
		if !bytes.HasPrefix(sector, []byte("UHSM")) || !bytes.Contains(sector, needle) {
			continue
		}
		end := 12 + int(binary.BigEndian.Uint16(sector[10:12]))
		copy(sector[6:10], []byte{0xff, 0xff, 0xff, 0xff})
		copy(sector[end:], recordTag(t, mockDeviceSecret, off/sectorLen, sector[:end]))
		n++
	}
	return n
}

func TestMaximumSequenceRecordDoesNotSwallowLaterWrites(t *testing.T) {
	state, old := bootedOnce(t)
	img := readState(t, state)
	point := old.Marshal()
	point = point[len(point)-97:]
	if reseq(t, img, point) == 0 {
		t.Fatal("no key record found: update reseq for the record layout")
	}
	path := writeState(t, img)

	s := startSim(t, "--state-file", path, "--deterministic-rng", "02")
	body := hsmBody(t, s.call(`{"hsm":{"generateKey":{"force":true}}}`), "generateKey")
	line, _ := body["publicKey"].(string)
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(want.Marshal(), old.Marshal()) {
		t.Fatal("rotation produced the same key")
	}
	s.powerOff()

	s = startSim(t, "--state-file", path)
	if got := publicKey(t, s); !bytes.Equal(got.Marshal(), want.Marshal()) {
		t.Error("generateKey reported success but the previous key is still in force")
	}
}

// A device written by earlier firmware has an older record in the other sector,
// or nothing there; the first boot replaces either with the record in use.
func TestBootRepairsAKeyRecordThatIsNotInBothSectors(t *testing.T) {
	s, state := bootProd(t, 3, false)
	s.powerOff()
	before := readState(t, state)
	s = startSim(t, "--state-file", state)
	hsmBody(t, s.call(changePinReq(statePin, newPin)), "changePin")
	s.powerOff()
	after := readState(t, state)

	// changePin left the newest record in KEY_B; put the old one in KEY_A.
	stale := bytes.Clone(after)
	copy(stale[keyAOffset:keyAOffset+sectorLen], before[keyAOffset:keyAOffset+sectorLen])
	single := bytes.Clone(after)
	copy(single[keyAOffset:keyAOffset+sectorLen], bytes.Repeat([]byte{0xff}, sectorLen))
	for name, img := range map[string][]byte{"stale": stale, "single": single} {
		path := writeState(t, img)
		startSim(t, "--state-file", path).powerOff()
		repaired := readState(t, path)
		if !sameRecordInBoth(repaired) {
			t.Fatalf("%s: not repaired by the boot", name)
		}
		for lost, damaged := range keyCopyLost(repaired) {
			d := startSim(t, "--state-file", writeState(t, damaged))
			t.Log(name, lost)
			wantPinInForce(t, d, newPin, statePin)
		}
	}
}
