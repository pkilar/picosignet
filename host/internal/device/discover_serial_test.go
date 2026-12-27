package device

import (
	"strings"
	"testing"

	"go.bug.st/serial/enumerator"
)

const (
	serialA = "0123456789abcdef"
	byIDA   = "usb-pid.codes_PicoSignet_" + serialA + "-if00"
)

// --serial names one whole USB serial string. Letter case is ignored, as
// documented; nothing shorter, longer or padded selects the device.
func TestDiscoverSerialMatchesTheWholeSerialOnly(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", serialA, byIDA)

	for _, want := range []string{
		serialA[:8], serialA[8:], serialA[1:15], "0" + serialA, serialA + "0", " " + serialA, serialA + " ", "*", "0123*",
	} {
		if got, err := DiscoverSerial(want); err == nil {
			t.Errorf("DiscoverSerial(%q) = %q; want no match", want, got)
		}
	}
	for _, want := range []string{serialA, strings.ToUpper(serialA)} {
		if _, err := DiscoverSerial(want); err != nil {
			t.Errorf("DiscoverSerial(%q): %v", want, err)
		}
	}
}

// Knowing the right serial string is not enough: a device with another VID or
// PID is not taken, whatever its by-id name or the enumerator says.
func TestDiscoverSerialStillRequiresVIDPID(t *testing.T) {
	for name, id := range map[string][2]string{
		"other vendor":  {"dead", "000a"},
		"other product": {"1209", "000b"},
	} {
		t.Run(name, func(t *testing.T) {
			ft := newFakeTree(t)
			ft.addTTY("ttyACM0", id[0], id[1], serialA, byIDA)
			listPorts = func() ([]*enumerator.PortDetails, error) {
				return []*enumerator.PortDetails{{Name: ft.dev("ttyACM0"), IsUSB: true, VID: id[0], PID: id[1], SerialNumber: serialA}}, nil
			}
			if got, err := DiscoverSerial(serialA); err == nil {
				t.Fatalf("accepted %q", got)
			}
		})
	}
}

// A second device that copies the first one's serial leaves nothing to choose
// between them, so discovery refuses.
func TestDiscoverRefusesTwoDevicesWithOneSerial(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", serialA, byIDA)
	ft.addTTY("ttyACM1", "1209", "000a", serialA, "")
	got, err := DiscoverSerial(serialA)
	if err == nil || !strings.Contains(err.Error(), "multiple PicoSignet devices") {
		t.Fatalf("got %q, %v; want a refusal", got, err)
	}
}

// The serial that counts is the one the USB device reports, not the one in a
// by-id link's name.
func TestDiscoverSerialTrustsTheDeviceOverTheByIDName(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", "fedcba9876543210", byIDA)
	if got, err := DiscoverSerial(serialA); err == nil {
		t.Fatalf("selected %q by its link name", got)
	}
}
