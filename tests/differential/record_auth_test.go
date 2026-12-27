package differential

// The flash records are authenticated: a forged one takes no effect, and the
// version 2 (CRC) records of earlier firmware are migrated at the first unwrap.
// Records are forged and checked in the --state-file image.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	// The simulator's OTP secret (hsm-core testhal) and another device's.
	mockDeviceSecret  = "usbhsm-mock-otp-secret-32bytes!!"
	otherDeviceSecret = "somebody-elses-otp-secret-32byte"

	imageLen = 7*sectorLen + 8
	// Offsets of the public key in a key record's payload.
	pubkeyStart, pubkeyEnd = 13, 13 + 97
)

// Sector indices in the image, and the byte naming each record pair in a tag.
const (
	timeA = iota
	timeB
	configA
	configB
	keyA
	keyB
)

var pairID = [6]byte{3, 3, 1, 1, 2, 2}

func recordTag(t *testing.T, secret string, sector int, record []byte) []byte {
	t.Helper()
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "picosignet-record-mac-v3", 32)
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("picosignet-record-v3"))
	m.Write([]byte{pairID[sector]})
	m.Write(record)
	return m.Sum(nil)
}

func header(version uint16, seq uint32, payload []byte) []byte {
	r := []byte("UHSM")
	r = binary.BigEndian.AppendUint16(r, version)
	r = binary.BigEndian.AppendUint32(r, seq)
	r = binary.BigEndian.AppendUint16(r, uint16(len(payload)))
	return append(r, payload...)
}

// v2Record is what anyone who can write the flash can make.
func v2Record(seq uint32, payload []byte) []byte {
	r := header(2, seq, payload)
	return binary.BigEndian.AppendUint32(r, crc32.ChecksumIEEE(r))
}

func v3Record(t *testing.T, secret string, sector int, seq uint32, payload []byte) []byte {
	t.Helper()
	r := header(3, seq, payload)
	return append(r, recordTag(t, secret, sector, r)...)
}

// put returns img with record as the content of one sector; nil erases it.
func put(img []byte, sector int, record []byte) []byte {
	out := bytes.Clone(img)
	s := out[sector*sectorLen : (sector+1)*sectorLen]
	for i := range s {
		s[i] = 0xff
	}
	copy(s, record)
	return out
}

// recordOf returns the version and payload of the record in a sector, with
// version 0 if there is none.
func recordOf(img []byte, sector int) (uint16, []byte) {
	s := img[sector*sectorLen : (sector+1)*sectorLen]
	if !bytes.HasPrefix(s, []byte("UHSM")) {
		return 0, nil
	}
	end := 12 + int(binary.BigEndian.Uint16(s[10:12]))
	return binary.BigEndian.Uint16(s[4:6]), s[12:end]
}

// wantAllVersion3 requires every record in the image to carry a valid tag, and
// the required sectors to hold one.
func wantAllVersion3(t *testing.T, img []byte, required ...int) {
	t.Helper()
	for sector := timeA; sector <= keyB; sector++ {
		s := img[sector*sectorLen : (sector+1)*sectorLen]
		version, payload := recordOf(img, sector)
		if version == 0 {
			if slices.Contains(required, sector) {
				t.Errorf("sector %d holds no record", sector)
			}
			continue
		}
		end := 12 + len(payload)
		if version != 3 || !hmac.Equal(s[end:end+32], recordTag(t, mockDeviceSecret, sector, s[:end])) {
			t.Errorf("sector %d: version %d, not an authentic version 3 record", sector, version)
		}
	}
}

// migratedProd returns the image of a locked production device with a time
// floor, and its CA public key.
func migratedProd(t *testing.T) ([]byte, ssh.PublicKey) {
	t.Helper()
	s, state := bootProd(t, 3, false)
	ca := publicKey(t, s)
	s.powerOff()
	img := readState(t, state)
	wantAllVersion3(t, img, configA, keyA, keyB)
	return img, ca
}

// forgeries are records of one pair made without the device secret.
func forgeries(t *testing.T, sector int, payload []byte) map[string][]byte {
	t.Helper()
	crcAsV3 := header(3, 0x7fffffff, payload)
	crcAsV3 = binary.BigEndian.AppendUint32(crcAsV3, crc32.ChecksumIEEE(crcAsV3))
	return map[string][]byte{
		"version 3 with a CRC":      crcAsV3,
		"version 3 with a zero tag": append(header(3, 0x7fffffff, payload), make([]byte, 32)...),
		"another device's tag":      v3Record(t, otherDeviceSecret, sector, 0x7fffffff, payload),
		"version 2":                 v2Record(0x7fffffff, payload),
	}
}

func TestForgedPublicKeyIsNeverReported(t *testing.T) {
	img, ca := migratedProd(t)
	attacker, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := attacker.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	_, payload := recordOf(img, keyA)
	forged := bytes.Clone(payload)
	copy(forged[pubkeyStart:pubkeyEnd], point)

	for name, record := range forgeries(t, keyA, forged) {
		// Beside the genuine record, in either copy: no effect.
		for _, sector := range []int{keyA, keyB} {
			s := startSim(t, "--state-file", writeState(t, put(img, sector, record)))
			if got := publicKey(t, s); !bytes.Equal(got.Marshal(), ca.Marshal()) {
				t.Errorf("%s in sector %d: the public key changed", name, sector)
			}
			s.powerOff()
		}
		// In place of it: no key is reported at all.
		for copies, damaged := range map[string][]byte{
			"both":        put(put(img, keyA, record), keyB, record),
			"A, B erased": put(put(img, keyA, record), keyB, nil),
			"B, A erased": put(put(img, keyB, record), keyA, nil),
		} {
			s := startSim(t, "--state-file", writeState(t, damaged))
			resp := s.call(`{"hsm":{"getPublicKey":{}}}`)
			hsm, _ := resp["hsm"].(map[string]any)
			if _, ok := hsm["getPublicKey"]; ok || hsm["error"] == nil {
				t.Errorf("%s, %s: getPublicKey = %v", name, copies, resp)
			}
			state := s.status()["state"]
			if name == "version 2" {
				wantHsmError(t, resp, "ERR_LOCKED")
			} else if state != "storageFault" {
				t.Errorf("%s, %s: state = %v, want storageFault", name, copies, state)
			}
			s.powerOff()
		}
	}
}

func TestForgedConfigTakesNoEffect(t *testing.T) {
	img, _ := migratedProd(t)
	_, payload := recordOf(img, configA)
	// init writes one copy; give the pair both.
	img = put(img, configB, img[configA*sectorLen:(configA+1)*sectorLen])
	forged := bytes.Clone(payload)
	forged[0] = 0    // dev mode
	forged[10] = 255 // retry budget

	wantProd := func(name string, image []byte) {
		t.Helper()
		s := startSim(t, "--state-file", writeState(t, image))
		status := s.status()
		if status["mode"] != "prod" || status["retryRemaining"] != float64(3) {
			t.Errorf("%s: status = %v", name, status)
		}
		s.powerOff()
	}
	for name, record := range forgeries(t, configA, forged) {
		wantProd(name+" in A", put(img, configA, record))
		wantProd(name+" in B", put(img, configB, record))
		s := startSim(t, "--state-file", writeState(t, put(put(img, configA, record), configB, record)))
		if state := s.status()["state"]; state != "storageFault" {
			t.Errorf("%s in both: state = %v, want storageFault", name, state)
		}
		s.powerOff()
	}
}

func TestForgedTimeFloorTakesNoEffect(t *testing.T) {
	img, _ := migratedProd(t)
	payload := binary.BigEndian.AppendUint64(nil, uint64(stateT+100_000_000))
	payload = binary.BigEndian.AppendUint32(payload, 900)

	for name, record := range forgeries(t, timeA, payload) {
		s := startSim(t, "--state-file", writeState(t, put(img, timeB, record)))
		wantHsmError(t, s.call(setTimeReq(stateT+100_000_000)), "ERR_BAD_REQUEST")
		hsmBody(t, s.call(setTimeReq(stateT+60)), "setTime")
		s.powerOff()

		s = startSim(t, "--state-file", writeState(t, put(put(img, timeA, record), timeB, record)))
		wantHsmError(t, s.call(setTimeReq(stateT+100_000_000)), "ERR_FLASH")
		if t.Failed() {
			t.Fatal(name)
		}
		s.powerOff()
	}
}

func TestVersion3KeyPayloadDoesNotOpenAsVersion2(t *testing.T) {
	img, _ := migratedProd(t)
	_, payload := recordOf(img, keyA)
	record := v2Record(1, payload)
	s := startSim(t, "--state-file", writeState(t, put(put(img, keyA, record), keyB, record)))
	wantHsmError(t, s.call(`{"hsm":{"getPublicKey":{}}}`), "ERR_LOCKED")
	wantHsmError(t, s.call(unlockReq(statePin)), "ERR_BAD_PIN")
}

// Images written by the firmware before records were authenticated: a
// production device (PIN statePin, 3 attempts) and a dev device, each with a
// time floor of 1700000000. Only the sectors in use are listed.
var version2Images = map[string]struct {
	ca      string
	sectors map[int]string
}{
	"prod": {
		ca: "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBK32wCqCnYTBl1yIx6I01eGrdvqwQL8QSww+vgmNl99cRc0AYR9G14BkNtTx3XMi34IMJ+2bsyEbXCqXxx5X3YWnD9mthauv/NiEY96mim2myGm5F9SvJX9FwaU0ba2gaw==",
		sectors: map[int]string{
			// timeA
			0: "5548534d000200000001000c000000006553f10000000384d3220ef3",
			// configA
			2: "5548534d000200000001000f01000001000000001701030000040095e91e32",
			// keyA
			4: "5548534d00020000000100be06d5f5682852961a7a069e501804adf6c02a829d84c1975c88c7a234d5e1ab76fab040bf" +
				"104b0c3ebe098d97df5c45cd00611f46d7806436d4f1dd7322df820c27ed9bb3211b5c2a97c71e57dd85a70fd9ad85ab" +
				"affcd88463dea68a6da6c869b917d4af257f45c1a5346dada06b41a334a69ac6aa5c7bb092f0ea0fc71bda9fedf4e31d" +
				"88309a230e679758fc0bb1d473146a1e2ad6fe264cef279d09b8ecc1f96cc179e594364f6eb63729caf7bcdddb0055d1" +
				"972d7cf63b0f5362320bb5704ada",
			// keyB
			5: "5548534d00020000000200be06d5f5682852961a7a069e501804adf6c02a829d84c1975c88c7a234d5e1ab76fab040bf" +
				"104b0c3ebe098d97df5c45cd00611f46d7806436d4f1dd7322df820c27ed9bb3211b5c2a97c71e57dd85a70fd9ad85ab" +
				"affcd88463dea68a6da6c869b917d4af257f45c1a5346dada06b41a334a69ac6aa5c7bb092f0ea0fc71bda9fedf4e31d" +
				"88309a230e679758fc0bb1d473146a1e2ad6fe264cef279d09b8ecc1f96cc179e594364f6eb63729caf7bcdddb0055d1" +
				"972d7cf63b0f5362320bc12a2dd6",
		},
	},
	"dev": {
		ca: "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBC7mN9E+BD2i7a0DbuFx4o0Srb9nQ32ya+NOMkUB2H2vKVi04KATJ90Fek+TtZxVzXJ8GqUNZxMbwKZu1mLAy3pwEnbbNcJ8LQVv49RWd6eUq4WfjNzrWgsDtwBR6dY/fg==",
		sectors: map[int]string{
			// timeA
			0: "5548534d000200000001000c000000006553f10000000384d3220ef3",
			// configA
			2: "5548534d000200000001000f0000000100000000170100000004006bb2bf0a",
			// keyA
			4: "5548534d00020000000100be05df056c98934584a671f2ce7e042ee637d13e043da2edad036ee171e28d12adbf67437d" +
				"b26be34e324501d87daf2958b4e0a01327dd057a4f93b59c55cd727c1aa50d67131bc0a66ed662c0cb7a701276db35c2" +
				"7c2d056fe3d45677a794ab859f8cdceb5a0b03b70051e9d63f7e60da8dcd25512c6cf9b0774c9321a6b34ec409d086e3" +
				"fdf6fb47749e328c3f08760ed981cbe3a8ea410c6ff591ee3e8265154e45a870794d43df27187d8f720a50036821d5f5" +
				"682852961a7a069e50185179cb65",
			// keyB
			5: "5548534d00020000000200be05df056c98934584a671f2ce7e042ee637d13e043da2edad036ee171e28d12adbf67437d" +
				"b26be34e324501d87daf2958b4e0a01327dd057a4f93b59c55cd727c1aa50d67131bc0a66ed662c0cb7a701276db35c2" +
				"7c2d056fe3d45677a794ab859f8cdceb5a0b03b70051e9d63f7e60da8dcd25512c6cf9b0774c9321a6b34ec409d086e3" +
				"fdf6fb47749e328c3f08760ed981cbe3a8ea410c6ff591ee3e8265154e45a870794d43df27187d8f720a50036821d5f5" +
				"682852961a7a069e50182523ac69",
		},
	},
}

const version2Floor = int64(1700000000)

func version2Image(t *testing.T, mode string) ([]byte, ssh.PublicKey) {
	t.Helper()
	fixture := version2Images[mode]
	img := bytes.Repeat([]byte{0xff}, imageLen)
	for sector, text := range fixture.sectors {
		record, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		img = put(img, sector, record)
	}
	copy(img[7*sectorLen:], bytes.Repeat([]byte{0x42}, 8))
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fixture.ca))
	if err != nil {
		t.Fatal(err)
	}
	return img, ca
}

func TestVersion2ProductionImageIsMigratedByTheFirstUnlock(t *testing.T) {
	img, ca := version2Image(t, "prod")
	state := writeState(t, img)
	s := startSim(t, "--state-file", state)
	status := s.status()
	if status["legacyRecords"] != true || status["keyPresent"] != true || status["keyType"] != nil {
		t.Errorf("status before the unlock = %v", status)
	}
	wantHsmError(t, s.call(`{"hsm":{"getPublicKey":{}}}`), "ERR_LOCKED")
	hsmBody(t, s.call(setTimeReq(version2Floor+60)), "setTime")
	unlock(t, s)
	if _, ok := s.status()["legacyRecords"]; ok {
		t.Error("legacyRecords still reported after the unlock")
	}
	if got := publicKey(t, s); !bytes.Equal(got.Marshal(), ca.Marshal()) {
		t.Error("the CA key changed")
	}
	s.powerOff()
	wantAllVersion3(t, readState(t, state), configA, configB, keyA, keyB)

	s = startSim(t, "--state-file", state)
	if got := publicKey(t, s); !bytes.Equal(got.Marshal(), ca.Marshal()) {
		t.Error("the CA key changed across the reboot")
	}
	unlock(t, s)
}

func TestVersion2DevImageIsMigratedAtBoot(t *testing.T) {
	img, ca := version2Image(t, "dev")
	state := writeState(t, img)
	s := startSim(t, "--state-file", state)
	if _, ok := s.status()["legacyRecords"]; ok {
		t.Error("legacyRecords still reported after the boot")
	}
	if got := publicKey(t, s); !bytes.Equal(got.Marshal(), ca.Marshal()) {
		t.Error("the CA key changed")
	}
	hsmBody(t, s.call(setTimeReq(version2Floor+60)), "setTime")
	userKey := ed25519Key(t)
	cert := extractCert(t, s.call(signReq(userKey, "k", []string{"a"}, "1h", nil, nil, nil)))
	verifyCASignature(t, cert, ca)
	s.powerOff()

	after := readState(t, state)
	wantAllVersion3(t, after, configA, configB, keyA, keyB)
	if slices.Equal(after, img) {
		t.Error("nothing was written")
	}
}
