// Package cli implements the PicoSignet provisioning/management commands and the
// bridge launcher.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pkilar/cerberus/messages"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/pkilar/picosignet/host/internal/bridge"
	"github.com/pkilar/picosignet/host/internal/device"
	"github.com/pkilar/picosignet/host/internal/hsmproto"
)

// Run dispatches a subcommand. Returns a process exit code.
func Run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "bridge":
		err = cmdBridge(rest)
	case "init":
		err = cmdInit(rest)
	case "generate-key":
		err = cmdGenerateKey(rest)
	case "pubkey":
		err = cmdPubkey(rest)
	case "unlock":
		err = cmdUnlock(rest)
	case "lock":
		err = cmdSimple(rest, "lock", &hsmproto.Request{Lock: &hsmproto.Empty{}})
	case "status":
		err = cmdStatus(rest)
	case "set-time":
		err = cmdSetTime(rest)
	case "change-pin":
		err = cmdChangePin(rest)
	case "factory-reset":
		err = cmdFactoryReset(rest)
	case "self-test":
		err = cmdSelfTest(rest)
	case "add-entropy":
		err = cmdAddEntropy(rest)
	case "reboot-bootloader":
		err = cmdRebootBootloader(rest)
	case "-h", "--help", "help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "picosignet: unknown command %q\n", cmd)
		usage()
		return 2
	}
	if err != nil {
		// Errors can quote a device or bridge (a key that does not parse, a USB
		// serial string), so every one is made safe for the terminal here.
		fmt.Fprintf(os.Stderr, "picosignet %s: %s\n", cmd, escapeControls(err.Error()))
		return 1
	}
	return 0
}

func usage() {
	fmt.Fprint(os.Stderr, `PicoSignet — RP2350 SSH-certificate HSM companion

usage: picosignet <command> [flags]

  bridge         expose the device over vsock/tcp/unix for ssh-cert-api
  init           initialize the device (--dev or --prod, one is required)
  generate-key   generate the on-device ECDSA P-384 CA key
  pubkey         print the CA public key (authorized_keys line)
  unlock         unlock a production-mode device with its PIN
  lock           re-lock a production-mode device
  status         print device status
  set-time       push wall-clock time to the device
  change-pin     change the production-mode PIN
factory-reset  erase all keys and config (destructive; prompts for the PIN
               in prod mode; forgotten-PIN recovery requires GPIO15 low at reset)
  self-test      run on-device self-tests and an end-to-end signing check
  add-entropy    mix host-supplied entropy into the device pool
reboot-bootloader  reset the device into the USB bootloader (for reflashing;
               prompts for the PIN in prod mode; recovery requires GPIO15 low at reset)

Common flags: --port <path> (default: auto-discover; refuses to guess if several
              devices are attached), --serial <hex> (pick one by USB serial),
              --timeout <dur>,
              --bridge unix:PATH|tcp:HOST:PORT (use a running bridge's +mgmt
              listener instead of the serial port; exclusive with --port)
`)
}

// ---- device helpers -------------------------------------------------------

type commonFlags struct {
	port    string
	serial  string
	bridge  string
	timeout time.Duration
}

// bindSerial registers the flags every serial-port consumer shares.
func bindSerial(fs *flag.FlagSet) *commonFlags {
	c := &commonFlags{}
	fs.StringVar(&c.port, "port", "", "serial device path (default: auto-discover)")
	fs.StringVar(&c.serial, "serial", "", "USB serial (hex, as shown by `status`) selecting one device when several are attached")
	fs.DurationVar(&c.timeout, "timeout", device.DefaultTimeout, "per-request timeout")
	return c
}

// bindCommon registers the serial flags plus --bridge, for subcommands that
// talk to the device and may do so through a running bridge.
func bindCommon(fs *flag.FlagSet) *commonFlags {
	c := bindSerial(fs)
	fs.StringVar(&c.bridge, "bridge", "", "send commands through a running bridge listener started with +mgmt "+
		"(unix:PATH or tcp:HOST:PORT) instead of opening the serial port; exclusive with --port")
	return c
}

// parseArgs parses a command's flags and refuses more than maxArgs other
// arguments. Flag parsing stops at the first of those, so ignoring one would
// silently ignore every flag after it too. It is not quoted back: it may be a
// PIN.
func parseArgs(fs *flag.FlagSet, args []string, maxArgs int) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > maxArgs {
		return fmt.Errorf("unexpected argument (flags come first; %s takes %d other arguments at most)", fs.Name(), maxArgs)
	}
	return nil
}

// connect opens the device for a command and reads its status, warning when it
// booted with the physical-recovery strap set. The status is nil when the
// device would not give one; the command's own request then says why.
func connect(c *commonFlags) (device.Conn, *hsmproto.Status, error) {
	conn, err := openDevice(c)
	if err != nil {
		return nil, nil, err
	}
	var status *hsmproto.Status
	if body, err := sendHsm(conn, &hsmproto.Request{Status: &hsmproto.Empty{}}, c.timeout); err == nil {
		status = body.Status
	}
	warnRecovery(status)
	warnLegacyRecords(status)
	return conn, status, nil
}

func warnRecovery(s *hsmproto.Status) {
	if s != nil && s.PhysicalRecovery {
		fmt.Fprintln(os.Stderr, "warning: the device booted with the physical-recovery strap set: it can be erased or reflashed "+
			"without the PIN, and it refuses to unlock. Remove the jumper and power-cycle it.")
	}
}

func warnLegacyRecords(s *hsmproto.Status) {
	if s != nil && s.LegacyRecords {
		fmt.Fprintln(os.Stderr, "warning: the device still holds flash records from older firmware, which are not authenticated. "+
			"Unlock it once to have them rewritten; until then a locked device does not report its public key.")
	}
}

func openDevice(c *commonFlags) (device.Conn, error) {
	if c.bridge != "" {
		if c.port != "" || c.serial != "" {
			return nil, errors.New("--bridge is mutually exclusive with --port and --serial")
		}
		if device.RemoteBridge(c.bridge) {
			fmt.Fprintf(os.Stderr, "warning: %s is not a loopback address; PINs and management commands sent through it cross the network unencrypted\n", safeText(c.bridge))
		}
		return device.DialBridge(c.bridge, c.timeout)
	}
	if c.port != "" && c.serial != "" {
		return nil, errors.New("--port and --serial are mutually exclusive")
	}
	return device.OpenSerial(c.port, c.serial, c.timeout)
}

// sendHsm round-trips one management request and returns the response body,
// surfacing a structured device error, or a change the device did not confirm,
// as a Go error.
func sendHsm(conn device.Conn, req *hsmproto.Request, timeout time.Duration) (*hsmproto.ResponseBody, error) {
	line, err := req.Marshal()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	raw, err := conn.RoundTrip(ctx, line)
	if err != nil {
		return nil, err
	}
	var resp hsmproto.Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decoding response: %w (%s)", err, safeText(string(raw)))
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("device: %s", safeText(*resp.Error))
	}
	if resp.Hsm == nil {
		return nil, fmt.Errorf("empty response: %s", safeText(string(raw)))
	}
	if e := resp.Hsm.Error; e != nil {
		if e.RemainingAttempts != nil {
			return nil, fmt.Errorf("%s: %s (%d attempts remaining)", safeText(e.Code), safeText(e.Message), *e.RemainingAttempts)
		}
		return nil, fmt.Errorf("%s: %s", safeText(e.Code), safeText(e.Message))
	}
	if err := confirmed(line, raw); err != nil {
		return nil, err
	}
	return resp.Hsm, nil
}

// confirmed checks the reply to a request that changes the device: it must hold
// that command's own member with ok set. An empty body, or the reply to some
// other command, is not success. Only the commands listed as reads are exempt,
// so a new command is held to this by default.
func confirmed(request, reply []byte) error {
	type members struct {
		Hsm map[string]struct {
			Ok bool `json:"ok"`
		} `json:"hsm"`
	}
	var sent, got members
	if err := json.Unmarshal(request, &sent); err != nil {
		return fmt.Errorf("reading back the request: %w", err)
	}
	if err := json.Unmarshal(reply, &got); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	for name := range sent.Hsm {
		switch name {
		case "status", "getPublicKey", "selfTest":
			continue
		}
		member, present := got.Hsm[name]
		if !present {
			return malformedReply(name)
		}
		if !member.Ok {
			return fmt.Errorf("the device did not confirm %q", name)
		}
	}
	return nil
}

// devicePromptsForPin reports whether factory-reset/reboot-bootloader should
// prompt for a PIN: only in prod mode, where the device actually gates on
// one. Dev mode and an uninitialized device ignore the field, so skip
// pestering the operator for it there. A status that could not be read falls
// back to prompting — better an unnecessary prompt than silently skipping a
// PIN the device actually requires.
func devicePromptsForPin(status *hsmproto.Status) bool {
	return status == nil || status.Mode == "prod"
}

// keyReplacementNeeds reports what `generate-key --force` has to ask for: a
// confirmation when a key is present, and the PIN as well when that key is on
// a prod device. An unread status answers yes to both, for the same reason as
// devicePromptsForPin.
func keyReplacementNeeds(status *hsmproto.Status) (keyPresent, prod bool) {
	if status == nil {
		return true, true
	}
	return status.KeyPresent, status.Mode == "prod"
}

// pipedStdin is a persistent reader for non-interactive PIN entry, so a
// multi-prompt flow (change-pin) reads successive lines correctly.
var pipedStdin *bufio.Reader

func readSecret(prompt string) (string, error) {
	if term.IsTerminal(int(syscall.Stdin)) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(syscall.Stdin))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	// Non-interactive: read one line from stdin (automation / HIL).
	if pipedStdin == nil {
		pipedStdin = bufio.NewReader(os.Stdin)
	}
	line, err := pipedStdin.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if line == "" && err != nil {
		return "", errors.New("no PIN available on stdin")
	}
	return line, nil
}

// ---- device output hygiene ------------------------------------------------

// malformedReply reports a reply that is well-formed JSON but lacks the body
// the request called for.
func malformedReply(cmd string) error {
	return fmt.Errorf("malformed device reply: missing %q response body", cmd)
}

// safeText renders a device-supplied string for a terminal or log: C0/C1
// controls, DEL, bidirectional overrides/isolates, line/paragraph separators
// and invalid UTF-8 are replaced by visible escapes, so a hostile or corrupt
// device cannot forge extra lines or reorder displayed text.
func safeText(s string) string {
	return escapeControls(strings.ReplaceAll(s, `\`, `\\`))
}

// escapeControls is safeText without the escaping of backslashes, for text that
// may hold parts already made safe.
func escapeControls(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == ' ':
			b.WriteByte(' ')
		case unicode.IsControl(r), !unicode.IsPrint(r), isBidiControl(r):
			if r > 0xffff {
				fmt.Fprintf(&b, `\U%08x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func isBidiControl(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) ||
		r == 0x200e || r == 0x200f || r == 0x061c
}

// parseSingleKey parses an authorized_keys-format line that must hold exactly
// one public key: no options, no further lines, no trailing data.
func parseSingleKey(raw string) (ssh.PublicKey, string, error) {
	trimmed := strings.TrimRight(raw, "\r\n")
	if strings.ContainsAny(trimmed, "\r\n") {
		return nil, "", errors.New("device public key spans multiple lines")
	}
	key, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return nil, "", fmt.Errorf("device returned an unparseable public key: %w", err)
	}
	if len(opts) != 0 {
		return nil, "", errors.New("device public key carries options")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("device public key has trailing data")
	}
	return key, comment, nil
}

// canonicalPublicKey re-encodes a device-supplied public key as a single
// authorized_keys line. The device's comment is kept only when it is printable
// ASCII without spaces. Operators redirect this output into
// TrustedUserCAKeys, so nothing the device sent may survive unvalidated.
func canonicalPublicKey(raw string) (string, error) {
	key, comment, err := parseSingleKey(raw)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if comment != "" && isPlainToken(comment) {
		line += " " + comment
	}
	return line, nil
}

func isPlainToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// ---- commands -------------------------------------------------------------

func cmdBridge(args []string) error {
	fs := flag.NewFlagSet("bridge", flag.ContinueOnError)
	c := bindSerial(fs)
	listen := fs.String("listen", "vsock:5000", "comma-separated listeners: vsock:PORT,tcp:HOST:PORT,unix:PATH; "+
		"suffix an individual entry with +mgmt (e.g. unix:/run/picosignet.sock+mgmt) to allow hsm management "+
		"commands on just that listener")
	allowRemoteMgmt := fs.Bool("allow-remote-mgmt", false, "permit hsm management commands from network clients "+
		"on every listener (prefer tagging one listener with +mgmt instead — see --listen)")
	maxPerIP := fs.Int("max-conns-per-ip", 8, "max concurrent connections from one source IP on tcp listeners "+
		"(0 = unlimited; not applied to unix or vsock listeners)")
	maxLifetime := fs.Duration("max-conn-lifetime", 0, "close each client connection after this long (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Ignoring a stray argument would serve the default listener, the most
	// exposed one, instead of what was asked for.
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (bridge takes flags only; listeners go in --listen, comma-separated)", fs.Arg(0))
	}
	if *maxPerIP < 0 {
		return errors.New("--max-conns-per-ip must be >= 0")
	}
	if *maxLifetime < 0 {
		return errors.New("--max-conn-lifetime must be >= 0")
	}
	conn, err := openDevice(c)
	if err != nil {
		return err
	}
	defer conn.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return bridge.Run(ctx, conn, bridge.Options{
		Listen:          splitNonEmpty(*listen),
		AllowRemoteMgmt: *allowRemoteMgmt,
		MaxConnsPerIP:   *maxPerIP,
		MaxConnLifetime: *maxLifetime,
	})
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	c := bindCommon(fs)
	dev := fs.Bool("dev", false, "initialize in development mode (no PIN: whoever holds the device can use it)")
	prod := fs.Bool("prod", false, "initialize in production mode (requires a PIN)")
	maxRetries := fs.Uint("max-retries", 10, "production PIN retry budget")
	wipe := fs.Bool("wipe-on-lockout", false, "erase the key when the retry budget is exhausted")
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	// No default: a mistyped --prod must not leave a device without a PIN.
	if *dev == *prod {
		return errors.New("usage: picosignet init --dev | --prod (exactly one)")
	}
	var prodOnly string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-retries" || f.Name == "wipe-on-lockout" {
			prodOnly = f.Name
		}
	})
	if *dev && prodOnly != "" {
		return fmt.Errorf("--%s applies only with --prod", prodOnly)
	}
	if *prod && (*maxRetries == 0 || *maxRetries > 255) {
		return errors.New("--max-retries must be between 1 and 255")
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()

	req := &hsmproto.InitReq{Mode: "dev"}
	if *prod {
		pin, err := readSecret("New PIN: ")
		if err != nil {
			return err
		}
		confirm, err := readSecret("Confirm PIN: ")
		if err != nil {
			return err
		}
		if pin != confirm {
			return errors.New("PINs do not match")
		}
		mr := uint8(*maxRetries)
		req = &hsmproto.InitReq{Mode: "prod", Pin: pin, MaxRetries: &mr, WipeOnLockout: wipe}
	}
	body, err := sendHsm(conn, &hsmproto.Request{Init: req}, c.timeout)
	if err != nil {
		return err
	}
	if body.Init == nil {
		return malformedReply("init")
	}
	fmt.Printf("initialized in %s mode\n", safeText(body.Init.Mode))
	return nil
}

func cmdGenerateKey(args []string) error {
	fs := flag.NewFlagSet("generate-key", flag.ContinueOnError)
	c := bindCommon(fs)
	force := fs.Bool("force", false, "replace an existing key (asks for confirmation and, in prod mode, the PIN)")
	yes := fs.Bool("yes", false, "skip the interactive confirmation for --force")
	physicalRecovery := fs.Bool("physical-recovery", false, "GPIO15 was held low during device reset; suppress PIN prompt only")
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, status, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	req := &hsmproto.GenerateKey{Force: *force}
	if *force {
		// Replacing a key destroys the old one for good, so it gets the same
		// care as factory-reset: a typed confirmation, and in prod mode the
		// PIN, which the device demands even while unlocked.
		keyPresent, prod := keyReplacementNeeds(status)
		if keyPresent && !*yes {
			fmt.Fprint(os.Stderr, "This REPLACES the CA key and destroys the old one. Type REPLACE to confirm: ")
			// The whole line: "REPLACE later" is not a confirmation.
			var typed string
			if _, err := fmt.Scanln(&typed); err != nil || typed != "REPLACE" {
				return errors.New("aborted")
			}
		}
		if keyPresent && prod && !*physicalRecovery {
			pin, err := readSecret("PIN: ")
			if err != nil {
				return err
			}
			req.Pin = pin
		}
	}
	body, err := sendHsm(conn, &hsmproto.Request{GenerateKey: req}, c.timeout)
	if err != nil {
		return err
	}
	if body.GenerateKey == nil {
		return malformedReply("generateKey")
	}
	line, err := canonicalPublicKey(body.GenerateKey.PublicKey)
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

func cmdPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	body, err := sendHsm(conn, &hsmproto.Request{GetPublicKey: &hsmproto.Empty{}}, c.timeout)
	if err != nil {
		return err
	}
	if body.GetPublicKey == nil {
		return malformedReply("getPublicKey")
	}
	line, err := canonicalPublicKey(body.GetPublicKey.PublicKey)
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	pin, err := readSecret("PIN: ")
	if err != nil {
		return err
	}
	if _, err := sendHsm(conn, &hsmproto.Request{Unlock: &hsmproto.PinReq{Pin: pin}}, c.timeout); err != nil {
		return err
	}
	fmt.Println("unlocked")
	if c.bridge == "" {
		fmt.Fprintln(os.Stderr, "note: a production device relocks when the host closes the serial port, "+
			"which happens as soon as this command exits.\n"+
			"      To keep it unlocked, run the bridge with a +mgmt listener and unlock through it:\n"+
			"        picosignet bridge --listen unix:/run/picosignet/mgmt.sock+mgmt,vsock:5000\n"+
			"        picosignet unlock --bridge unix:/run/picosignet/mgmt.sock")
	}
	return nil
}

func cmdSimple(args []string, name string, req *hsmproto.Request) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := sendHsm(conn, req, c.timeout); err != nil {
		return err
	}
	fmt.Printf("%s: ok\n", name)
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, err := openDevice(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	body, err := sendHsm(conn, &hsmproto.Request{Status: &hsmproto.Empty{}}, c.timeout)
	if err != nil {
		return err
	}
	s := body.Status
	if s == nil {
		return malformedReply("status")
	}
	warnRecovery(s)
	warnLegacyRecords(s)
	fmt.Printf("state:        %s\n", safeText(s.State))
	fmt.Printf("mode:         %s\n", safeText(s.Mode))
	fmt.Printf("key present:  %t\n", s.KeyPresent)
	if s.KeyType != "" {
		fmt.Printf("key type:     %s\n", safeText(s.KeyType))
	}
	fmt.Printf("unlocked:     %t\n", s.Unlocked)
	fmt.Printf("clock set:    %t\n", s.ClockSet)
	if s.RetryRemaining != nil {
		fmt.Printf("retries left: %d\n", *s.RetryRemaining)
	}
	fmt.Printf("firmware:     %s\n", safeText(s.FwVersion))
	fmt.Printf("serial:       %s\n", safeText(s.Serial))
	fmt.Printf("otp secret:   %t\n", s.OtpSecret)
	fmt.Printf("glitch det:   %t\n", s.GlitchArmed)
	fmt.Printf("secure boot:  %t\n", s.SecureBoot)
	fmt.Printf("recovery:     %t\n", s.PhysicalRecovery)
	fmt.Printf("legacy recs:  %t\n", s.LegacyRecords)
	if s.GlitchReset {
		fmt.Printf("WARNING: last reset was a glitch-detector trigger\n")
	}
	if s.KeyType == legacyKeyType {
		fmt.Print(legacyKeyWarning)
	}
	return nil
}

// legacyKeyType is the CA key type of earlier firmware. Current firmware
// keeps such a key only so it can be rotated, and never signs with it.
const legacyKeyType = "ssh-ed25519"

const legacyKeyWarning = `WARNING: the CA key is Ed25519, which this firmware no longer signs with.
         Rotate it to ECDSA P-384: unlock, run 'picosignet generate-key --force',
         add the new CA line to sshd's TrustedUserCAKeys, then remove the old one.
`

func cmdSetTime(args []string) error {
	fs := flag.NewFlagSet("set-time", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 1); err != nil {
		return err
	}
	unix := time.Now().Unix()
	if fs.NArg() > 0 {
		v, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid unix time: %w", err)
		}
		unix = v
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := sendHsm(conn, &hsmproto.Request{SetTime: &hsmproto.SetTimeReq{UnixSeconds: unix}}, c.timeout); err != nil {
		return err
	}
	fmt.Printf("clock set to %s\n", time.Unix(unix, 0).UTC().Format(time.RFC3339))
	return nil
}

func cmdChangePin(args []string) error {
	fs := flag.NewFlagSet("change-pin", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	cur, err := readSecret("Current PIN: ")
	if err != nil {
		return err
	}
	next, err := readSecret("New PIN: ")
	if err != nil {
		return err
	}
	confirm, err := readSecret("Confirm new PIN: ")
	if err != nil {
		return err
	}
	if next != confirm {
		return errors.New("new PINs do not match")
	}
	if _, err := sendHsm(conn, &hsmproto.Request{ChangePin: &hsmproto.ChangePinReq{CurrentPin: cur, NewPin: next}}, c.timeout); err != nil {
		return err
	}
	fmt.Println("PIN changed")
	return nil
}

func cmdFactoryReset(args []string) error {
	fs := flag.NewFlagSet("factory-reset", flag.ContinueOnError)
	c := bindCommon(fs)
	yes := fs.Bool("yes", false, "skip the interactive confirmation")
	physicalRecovery := fs.Bool("physical-recovery", false, "GPIO15 was held low during device reset; suppress PIN prompt only")
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	if !*yes {
		fmt.Fprint(os.Stderr, "This ERASES the CA key and all config. Type ERASE to confirm: ")
		// The whole line: "ERASE nothing" is not a confirmation.
		var typed string
		if _, err := fmt.Scanln(&typed); err != nil || typed != "ERASE" {
			return errors.New("aborted")
		}
	}
	conn, status, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()

	req := &hsmproto.FactoryResetReq{Confirm: "ERASE"}
	if !*physicalRecovery && devicePromptsForPin(status) {
		pin, err := readSecret("PIN: ")
		if err != nil {
			return err
		}
		req.Pin = pin
	}
	if _, err := sendHsm(conn, &hsmproto.Request{FactoryReset: req}, c.timeout); err != nil {
		return err
	}
	fmt.Println("device erased")
	return nil
}

func cmdRebootBootloader(args []string) error {
	fs := flag.NewFlagSet("reboot-bootloader", flag.ContinueOnError)
	c := bindCommon(fs)
	physicalRecovery := fs.Bool("physical-recovery", false, "GPIO15 was held low during device reset; suppress PIN prompt only")
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, status, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()

	req := &hsmproto.RebootBootloader{}
	if !*physicalRecovery && devicePromptsForPin(status) {
		pin, err := readSecret("PIN: ")
		if err != nil {
			return err
		}
		req.Pin = pin
	}
	// The device acks, then resets into BOOTSEL ~90ms later and disconnects.
	if _, err := sendHsm(conn, &hsmproto.Request{RebootBootloader: req}, c.timeout); err != nil {
		return err
	}
	fmt.Println("rebooting into BOOTSEL; the device will appear as the RP2350 drive")
	return nil
}

func cmdAddEntropy(args []string) error {
	fs := flag.NewFlagSet("add-entropy", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: picosignet add-entropy <hex>")
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := sendHsm(conn, &hsmproto.Request{AddEntropy: &hsmproto.AddEntropy{Hex: fs.Arg(0)}}, c.timeout); err != nil {
		return err
	}
	fmt.Println("entropy mixed")
	return nil
}

// cmdSelfTest runs the device's KAT self-test and an end-to-end signing check:
// it signs a freshly generated key and verifies the certificate with
// x/crypto/ssh against the device's CA public key.
func cmdSelfTest(args []string) error {
	fs := flag.NewFlagSet("self-test", flag.ContinueOnError)
	c := bindCommon(fs)
	if err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	conn, _, err := connect(c)
	if err != nil {
		return err
	}
	defer conn.Close()

	// On-device KATs.
	body, err := sendHsm(conn, &hsmproto.Request{SelfTest: &hsmproto.Empty{}}, c.timeout)
	if err != nil {
		return err
	}
	st := body.SelfTest
	if st == nil {
		return malformedReply("selfTest")
	}
	fmt.Printf("device self-test: ok=%t p384=%s sha2=%s aead=%s drbg=%s flash=%s otp=%s\n",
		st.Ok, safeText(st.Tests.P384Kat), safeText(st.Tests.Sha2Kat), safeText(st.Tests.AeadKat),
		safeText(st.Tests.DrbgHealth), safeText(st.Tests.FlashCrc), safeText(st.Tests.OtpSecret))
	if !st.Ok {
		return errors.New("on-device self-test failed")
	}

	// End-to-end signing check.
	pkBody, err := sendHsm(conn, &hsmproto.Request{GetPublicKey: &hsmproto.Empty{}}, c.timeout)
	if err != nil {
		return fmt.Errorf("getting CA public key: %w", err)
	}
	if pkBody.GetPublicKey == nil {
		return malformedReply("getPublicKey")
	}
	caPub, _, err := parseSingleKey(pkBody.GetPublicKey.PublicKey)
	if err != nil {
		return fmt.Errorf("parsing CA public key: %w", err)
	}

	// Ensure the device has a clock (sign fails closed otherwise).
	if _, err := sendHsm(conn, &hsmproto.Request{SetTime: &hsmproto.SetTimeReq{UnixSeconds: time.Now().Unix()}}, c.timeout); err != nil {
		return err
	}

	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sshUser, err := ssh.NewPublicKey(userPub)
	if err != nil {
		return err
	}
	userLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshUser)))

	signReq := messages.Request{SignSshKey: &messages.EnclaveSigningRequest{
		SSHKey:     userLine,
		KeyID:      "picosignet-self-test",
		Principals: []string{"selftest"},
		Validity:   "5m",
	}}
	reqLine, err := json.Marshal(signReq)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	raw, err := conn.RoundTrip(ctx, reqLine)
	if err != nil {
		return err
	}
	var signResp messages.Response
	if err := json.Unmarshal(raw, &signResp); err != nil {
		return fmt.Errorf("decoding sign response: %w", err)
	}
	if signResp.Error != nil {
		return fmt.Errorf("signing: %s", safeText(*signResp.Error))
	}
	if signResp.SignSshKey == nil || signResp.SignSshKey.SignedKey == "" {
		return errors.New("no certificate in response")
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signResp.SignSshKey.SignedKey))
	if err != nil {
		return fmt.Errorf("parsing certificate: %w", err)
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		return errors.New("signed key is not a certificate")
	}
	if err := caPub.Verify(bytesForSigning(cert), cert.Signature); err != nil {
		return fmt.Errorf("certificate signature does not verify: %w", err)
	}
	if err := checkSelfTestCert(cert, sshUser, "picosignet-self-test", []string{"selftest"}); err != nil {
		return err
	}
	fmt.Println("end-to-end signing check: ok (certificate verifies against the device CA and matches the request)")
	return nil
}

// checkSelfTestCert confirms the certificate is for the key, identity and
// principals the self-test asked for. A CA signature alone only proves the
// device signed something, not that it signed this request.
func checkSelfTestCert(cert *ssh.Certificate, wantKey ssh.PublicKey, wantKeyID string, wantPrincipals []string) error {
	if cert.CertType != ssh.UserCert {
		return fmt.Errorf("certificate type is %d, want user certificate (%d)", cert.CertType, ssh.UserCert)
	}
	if cert.Key == nil || !bytes.Equal(cert.Key.Marshal(), wantKey.Marshal()) {
		return errors.New("certificate was issued for a different public key than the one submitted")
	}
	if cert.KeyId != wantKeyID {
		return fmt.Errorf("certificate key ID is %s, want %s", safeText(cert.KeyId), safeText(wantKeyID))
	}
	if !slices.Equal(cert.ValidPrincipals, wantPrincipals) {
		quoted := make([]string, len(cert.ValidPrincipals))
		for i, p := range cert.ValidPrincipals {
			quoted[i] = safeText(p)
		}
		return fmt.Errorf("certificate principals are [%s], want %v", strings.Join(quoted, " "), wantPrincipals)
	}
	return nil
}

func bytesForSigning(cert *ssh.Certificate) []byte {
	c2 := *cert
	c2.Signature = nil
	out := c2.Marshal()
	return out[:len(out)-4]
}

func splitNonEmpty(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
