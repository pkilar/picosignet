package device

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.bug.st/serial/enumerator"
)

// fakeTree is a synthetic /dev + /sys layout.
type fakeTree struct {
	t    *testing.T
	root string
}

func newFakeTree(t *testing.T) *fakeTree {
	t.Helper()
	ft := &fakeTree{t: t, root: t.TempDir()}
	oldBy, oldTTY, oldSys, oldList, oldUSB := byIDGlob, ttyGlob, sysfsTTYRoot, listPorts, sysfsUSBRoot
	byIDGlob = filepath.Join(ft.root, "dev/serial/by-id/*PicoSignet*")
	ttyGlob = filepath.Join(ft.root, "dev/ttyACM*")
	sysfsTTYRoot = filepath.Join(ft.root, "sys/class/tty")
	sysfsUSBRoot = filepath.Join(ft.root, "sys/bus/usb/devices")
	listPorts = func() ([]*enumerator.PortDetails, error) { return nil, nil }
	t.Cleanup(func() {
		byIDGlob, ttyGlob, sysfsTTYRoot, listPorts, sysfsUSBRoot = oldBy, oldTTY, oldSys, oldList, oldUSB
	})
	for _, d := range []string{"dev/serial/by-id", "sys/class/tty", "sys/bus/usb/devices"} {
		ft.must(os.MkdirAll(filepath.Join(ft.root, d), 0o755))
	}
	return ft
}

func (f *fakeTree) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

// addTTY creates /dev/<tty> backed by a USB device with the given identity,
// and, when byID is non-empty, a by-id symlink to it.
func (f *fakeTree) addTTY(tty, vid, pid, serial, byID string) {
	f.t.Helper()
	f.must(os.WriteFile(filepath.Join(f.root, "dev", tty), nil, 0o644))
	usbDev := filepath.Join(f.root, "sys/devices/usb-"+tty)
	iface := filepath.Join(usbDev, "1-1:1.0")
	f.must(os.MkdirAll(iface, 0o755))
	f.must(os.WriteFile(filepath.Join(usbDev, "idVendor"), []byte(vid+"\n"), 0o644))
	f.must(os.WriteFile(filepath.Join(usbDev, "idProduct"), []byte(pid+"\n"), 0o644))
	f.must(os.WriteFile(filepath.Join(usbDev, "serial"), []byte(serial+"\n"), 0o644))
	ttyDir := filepath.Join(f.root, "sys/class/tty", tty)
	f.must(os.MkdirAll(ttyDir, 0o755))
	f.must(os.Symlink(iface, filepath.Join(ttyDir, "device")))
	if byID != "" {
		f.must(os.Symlink(filepath.Join(f.root, "dev", tty), filepath.Join(f.root, "dev/serial/by-id", byID)))
	}
}

func (f *fakeTree) dev(name string) string { return filepath.Join(f.root, "dev", name) }

func TestDiscoverSingleDeviceDedupesByIDAndTTY(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", "0123456789abcdef", "usb-pid.codes_PicoSignet_0123456789abcdef-if00")
	got, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "/by-id/") {
		t.Errorf("got %q, want the stable by-id path", got)
	}
}

func TestDiscoverTTYOnlyNeedsSysfsVouching(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", "aaaa", "")
	ft.addTTY("ttyACM1", "046d", "c52b", "other", "") // unrelated CDC device
	got, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	if got != ft.dev("ttyACM0") {
		t.Errorf("got %q", got)
	}
}

func TestDiscoverRejectsLookalikeByIDName(t *testing.T) {
	ft := newFakeTree(t)
	// Product name matches but VID:PID does not.
	ft.addTTY("ttyACM0", "dead", "beef", "x", "usb-evil_PicoSignet_x-if00")
	if _, err := Discover(); err == nil {
		t.Fatal("accepted a device with the wrong VID:PID")
	}
}

func TestDiscoverAmbiguousListsEachAndSerialSelects(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", "1111111111111111", "usb-pid.codes_PicoSignet_1111111111111111-if00")
	ft.addTTY("ttyACM1", "1209", "000a", "2222222222222222", "usb-pid.codes_PicoSignet_2222222222222222-if00")

	_, err := Discover()
	if err == nil {
		t.Fatal("expected ambiguity error")
	}
	for _, want := range []string{"1111111111111111", "2222222222222222", "--port", "--serial"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}

	got, err := DiscoverSerial("2222222222222222")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "2222222222222222") {
		t.Errorf("got %q", got)
	}
	if _, err := DiscoverSerial("3333333333333333"); err == nil ||
		!strings.Contains(err.Error(), "3333333333333333") {
		t.Errorf("unknown serial: got %v", err)
	}
}

func TestDiscoverEnumeratorDuplicateIsDeduped(t *testing.T) {
	ft := newFakeTree(t)
	ft.addTTY("ttyACM0", "1209", "000a", "abcd", "usb-pid.codes_PicoSignet_abcd-if00")
	listPorts = func() ([]*enumerator.PortDetails, error) {
		return []*enumerator.PortDetails{{Name: ft.dev("ttyACM0"), IsUSB: true, VID: "1209", PID: "000A", SerialNumber: "abcd"}}, nil
	}
	if _, err := Discover(); err != nil {
		t.Fatalf("same device via by-id, ttyACM and enumerator must not be ambiguous: %v", err)
	}
}

func TestDiscoverNone(t *testing.T) {
	newFakeTree(t)
	if _, err := Discover(); err == nil || !strings.Contains(err.Error(), "no PicoSignet device found") {
		t.Errorf("got %v", err)
	}
}

func TestSerialFromByID(t *testing.T) {
	if got := serialFromByID("/dev/serial/by-id/usb-pid.codes_PicoSignet_0123abcd-if00"); got != "0123abcd" {
		t.Errorf("got %q", got)
	}
	if got := serialFromByID("/dev/serial/by-id/usb-foo"); got != "" {
		t.Errorf("got %q", got)
	}
}
