package cli

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/pkilar/picosignet/host/internal/hsmproto"
)

func testKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestSafeText(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain text 123", "plain text 123"},
		{"a\nb", `a\u000ab`},
		{"a\rb", `a\u000db`},
		{"esc\x1b[2J", `esc\u001b[2J`},
		{"del\x7f", `del\u007f`},
		{"c1\u0085x", `c1\u0085x`},
		{"rlo\u202eabc", `rlo\u202eabc`},
		{"iso\u2066x\u2069", `iso\u2066x\u2069`},
		{"sep\u2028x", `sep\u2028x`},
		{"bad\xffutf", `bad\xffutf`},
		{`back\slash`, `back\\slash`},
		{"héllo", "héllo"},
	}
	for _, tt := range tests {
		if got := safeText(tt.in); got != tt.want {
			t.Errorf("safeText(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCanonicalPublicKey(t *testing.T) {
	good := testKeyLine(t)
	other := testKeyLine(t)

	ok := []struct{ name, in, want string }{
		{"bare", good, good},
		{"trailing newline", good + "\n", good},
		{"plain comment kept", good + " ca@host", good + " ca@host"},
		{"comment with spaces dropped", good + " my ca key", good},
		{"comment with unicode dropped", good + " cä", good},
	}
	for _, tt := range ok {
		t.Run(tt.name, func(t *testing.T) {
			got, err := canonicalPublicKey(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}

	bad := map[string]string{
		"second key line":      good + "\n" + other,
		"second key via CR":    good + "\r" + other,
		"options":              `command="/bin/sh" ` + good,
		"cert-authority":       "cert-authority " + good,
		"garbage":              "not a key",
		"empty":                "",
		"garbage then key":     "junk\n" + good,
		"comment newline join": good + " x\n" + other,
	}
	for name, in := range bad {
		t.Run("reject "+name, func(t *testing.T) {
			got, err := canonicalPublicKey(in)
			if err == nil {
				t.Fatalf("accepted %q -> %q", in, got)
			}
		})
	}
}

func TestCheckSelfTestCert(t *testing.T) {
	newKey := func() (ssh.PublicKey, ssh.Signer) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sp, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		sg, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return sp, sg
	}
	userKey, _ := newKey()
	otherKey, _ := newKey()
	_, ca := newKey()

	issue := func(key ssh.PublicKey, id string, principals []string, typ uint32) *ssh.Certificate {
		c := &ssh.Certificate{Key: key, KeyId: id, ValidPrincipals: principals, CertType: typ, ValidBefore: ssh.CertTimeInfinity}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		return c
	}
	const id = "picosignet-self-test"
	want := []string{"selftest"}

	if err := checkSelfTestCert(issue(userKey, id, want, ssh.UserCert), userKey, id, want); err != nil {
		t.Fatalf("good cert rejected: %v", err)
	}
	for name, c := range map[string]*ssh.Certificate{
		"wrong key":        issue(otherKey, id, want, ssh.UserCert),
		"wrong key id":     issue(userKey, "other", want, ssh.UserCert),
		"wrong principals": issue(userKey, id, []string{"root"}, ssh.UserCert),
		"extra principal":  issue(userKey, id, []string{"selftest", "root"}, ssh.UserCert),
		"host cert":        issue(userKey, id, want, ssh.HostCert),
	} {
		if err := checkSelfTestCert(c, userKey, id, want); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSendHsmEscapesDeviceStrings(t *testing.T) {
	reply := `{"hsm":{"error":{"code":"E\nFAKE","message":"bad\u001b[31m ‮"}}}`
	err := roundTripErr(t, reply)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, r := range msg {
		if r < ' ' || r == 0x7f || r == 0x202e {
			t.Errorf("unescaped control rune %U in %q", r, msg)
		}
	}
	if !strings.Contains(msg, `\u000a`) {
		t.Errorf("missing escape in %q", msg)
	}
}

func TestMalformedRepliesDoNotPanic(t *testing.T) {
	// A reply with an empty hsm body decodes fine but carries no payload.
	for _, tc := range []struct {
		name string
		run  func(args []string) error
	}{
		{"init", func(args []string) error { return cmdInit(append([]string{"--dev"}, args...)) }},
		{"generate-key", cmdGenerateKey},
		{"pubkey", cmdPubkey},
		{"status", cmdStatus},
		{"self-test", cmdSelfTest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := serveReplies(t, `{"hsm":{}}`)
			err := tc.run([]string{"--bridge", "unix:" + sock, "--timeout", "2s"})
			if err == nil {
				t.Fatal("expected error for empty hsm reply")
			}
			if !strings.Contains(err.Error(), "malformed device reply") {
				t.Errorf("got %v", err)
			}
		})
	}
}

// serveReplies starts a unix server that answers every request line with reply.
func serveReplies(t *testing.T, reply string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "r.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write([]byte(reply + "\n"))
			}()
		}
	}()
	return sock
}

func roundTripErr(t *testing.T, reply string) error {
	t.Helper()
	sock := serveReplies(t, reply)
	conn, err := openDevice(&commonFlags{bridge: "unix:" + sock, timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sendHsm(conn, &hsmproto.Request{Status: &hsmproto.Empty{}}, 2*time.Second)
	return err
}

// captureStdout runs fn with os.Stdout redirected and returns what it printed.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()
	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	runErr := fn()
	w.Close()
	return string(<-done), runErr
}

func TestStatusReportsKeyTypeAndWarnsAboutEd25519(t *testing.T) {
	for _, tc := range []struct {
		keyType  string
		wantWarn bool
	}{
		{"ecdsa-sha2-nistp384", false},
		{"ssh-ed25519", true},
	} {
		t.Run(tc.keyType, func(t *testing.T) {
			reply := `{"hsm":{"status":{"state":"prodLocked","mode":"prod","keyPresent":true,"keyType":"` +
				tc.keyType + `","unlocked":false,"clockSet":false,"uptimeMs":1,"fwVersion":"0.4.0",` +
				`"serial":"00","heapFreeBytes":0,"otpSecret":true,"glitchArmed":true,"secureBoot":true,"glitchReset":false}}}`
			sock := serveReplies(t, reply)
			out, err := captureStdout(t, func() error {
				return cmdStatus([]string{"--bridge", "unix:" + sock, "--timeout", "2s"})
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "key type:     "+tc.keyType+"\n") {
				t.Errorf("key type line missing from:\n%s", out)
			}
			if got := strings.Contains(out, "generate-key --force"); got != tc.wantWarn {
				t.Errorf("rotation warning shown = %t, want %t:\n%s", got, tc.wantWarn, out)
			}
		})
	}
}
