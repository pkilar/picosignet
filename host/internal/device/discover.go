package device

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"go.bug.st/serial/enumerator"
)

// Filesystem roots used by discovery. Package variables so tests can point
// them at a synthetic tree.
var (
	byIDGlob     = "/dev/serial/by-id/*PicoSignet*"
	ttyGlob      = "/dev/ttyACM*"
	sysfsTTYRoot = "/sys/class/tty"
	listPorts    = func() ([]*enumerator.PortDetails, error) { return enumerator.GetDetailedPortsList() }
)

// candidate is one serial port that looks like a PicoSignet.
type candidate struct {
	path   string // path to open (the stable by-id symlink when there is one)
	serial string // USB iSerial string; empty if unknown
}

// Discover finds the device's serial path. It refuses to guess: if more than
// one PicoSignet is attached, it returns an error listing each so the caller
// can pick with --port or --serial.
func Discover() (string, error) { return DiscoverSerial("") }

// DiscoverSerial is Discover restricted to the device whose USB serial string
// equals usbSerial (case-insensitive) when usbSerial is non-empty.
func DiscoverSerial(usbSerial string) (string, error) {
	cands := findCandidates()
	if usbSerial != "" {
		var matched []candidate
		for _, c := range cands {
			if strings.EqualFold(c.serial, usbSerial) {
				matched = append(matched, c)
			}
		}
		if len(matched) == 0 && len(cands) > 0 {
			return "", fmt.Errorf("no PicoSignet with USB serial %q (found: %s)", usbSerial, describe(cands))
		}
		cands = matched
	}
	switch len(cands) {
	case 1:
		return cands[0].path, nil
	case 0:
	default:
		return "", fmt.Errorf("multiple PicoSignet devices found: %s — choose one with --port <path> or --serial <hex>", describe(cands))
	}
	// No serial port matched. If the device is nonetheless sitting on the USB
	// bus, the problem isn't a missing device but a missing tty: the CDC-ACM
	// driver never bound, so distinguish that case with an actionable message.
	if usbDeviceAttached() {
		return "", fmt.Errorf("PicoSignet is attached to USB (%s:%s) but exposes no serial port — "+
			"the CDC-ACM kernel driver (cdc_acm) is not bound. This usually means the kernel was "+
			"upgraded without rebooting, or cdc_acm is not loaded. Reboot (or run 'sudo modprobe "+
			"cdc_acm'), then retry; or pass --port explicitly", usbVID, usbPID)
	}
	return "", errors.New("no PicoSignet device found (set the path explicitly with --port)")
}

func describe(cands []candidate) string {
	parts := make([]string, len(cands))
	for i, c := range cands {
		serial := c.serial
		if serial == "" {
			serial = "unknown"
		}
		parts[i] = fmt.Sprintf("%s (serial %s)", c.path, serial)
	}
	return strings.Join(parts, ", ")
}

// findCandidates gathers PicoSignet ports from the by-id symlinks, the
// /dev/ttyACM* nodes and USB enumeration, dedupes them by resolved device node,
// and drops any whose sysfs VID:PID is not the PicoSignet's. The result is
// sorted by path for stable messages.
func findCandidates() []candidate {
	byReal := map[string]*candidate{}
	add := func(path, serialHint string, requireIDs bool) {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			real = path
		}
		info, ok := usbInfoForTTY(filepath.Base(real))
		if ok && !(strings.EqualFold(info.vid, usbVID) && strings.EqualFold(info.pid, usbPID)) {
			return // verified to be some other device
		}
		if !ok && requireIDs {
			return // cannot tell what this is
		}
		serial := serialHint
		if ok && info.serial != "" {
			serial = info.serial
		}
		if existing, dup := byReal[real]; dup {
			// Prefer the stable by-id name, and fill in a missing serial.
			if strings.Contains(path, "/by-id/") {
				existing.path = path
			}
			if existing.serial == "" {
				existing.serial = serial
			}
			return
		}
		byReal[real] = &candidate{path: path, serial: serial}
	}

	// by-id names carry the name and serial; a failed sysfs lookup (containers,
	// non-Linux) is tolerated because the name itself is the evidence.
	matches, _ := filepath.Glob(byIDGlob)
	for _, m := range matches {
		add(m, serialFromByID(m), false)
	}
	// Bare tty nodes carry no identity of their own, so sysfs must vouch.
	ttys, _ := filepath.Glob(ttyGlob)
	for _, t := range ttys {
		add(t, "", true)
	}
	if ports, err := listPorts(); err == nil {
		for _, p := range ports {
			if p.IsUSB && strings.EqualFold(p.VID, usbVID) && strings.EqualFold(p.PID, usbPID) {
				add(p.Name, p.SerialNumber, false)
			}
		}
	}

	out := make([]candidate, 0, len(byReal))
	for _, c := range byReal {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// serialFromByID extracts <serial> from usb-<vendor>_PicoSignet_<serial>-ifNN.
func serialFromByID(path string) string {
	base := filepath.Base(path)
	_, rest, ok := strings.Cut(base, "_PicoSignet_")
	if !ok {
		return ""
	}
	if i := strings.LastIndex(rest, "-if"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

type usbInfo struct{ vid, pid, serial string }

// usbInfoForTTY resolves /sys/class/tty/<name>/device to its USB device
// directory (the nearest ancestor holding idVendor) and reads its identity.
func usbInfoForTTY(name string) (usbInfo, bool) {
	if runtime.GOOS != "linux" {
		return usbInfo{}, false
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(sysfsTTYRoot, name, "device"))
	if err != nil {
		return usbInfo{}, false
	}
	for range 4 {
		if vid, err := os.ReadFile(filepath.Join(dir, "idVendor")); err == nil {
			pid, err := os.ReadFile(filepath.Join(dir, "idProduct"))
			if err != nil {
				return usbInfo{}, false
			}
			serial, _ := os.ReadFile(filepath.Join(dir, "serial"))
			return usbInfo{
				vid:    strings.TrimSpace(string(vid)),
				pid:    strings.TrimSpace(string(pid)),
				serial: strings.TrimSpace(string(serial)),
			}, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return usbInfo{}, false
}
