package cli

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// serveKeyDevice starts a unix server that answers status with statusReply
// and anything else with a generateKey success, recording every request line.
func serveKeyDevice(t *testing.T, statusReply string) (sock string, requests func() []string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	keyReply, err := json.Marshal(map[string]any{
		"hsm": map[string]any{"generateKey": map[string]any{"ok": true, "publicKey": line}},
	})
	if err != nil {
		t.Fatal(err)
	}

	sock = filepath.Join(t.TempDir(), "k.sock")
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
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					req := sc.Text()
					mu.Lock()
					seen = append(seen, req)
					mu.Unlock()
					reply := string(keyReply)
					if strings.Contains(req, `"status"`) {
						reply = statusReply
					}
					if _, err := c.Write([]byte(reply + "\n")); err != nil {
						return
					}
				}
				// A read error only means the client went away.
				_ = sc.Err()
			}()
		}
	}()
	return sock, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// withPipedStdin feeds input to the non-interactive PIN reader for one test.
func withPipedStdin(t *testing.T, input string) {
	t.Helper()
	prev := pipedStdin
	pipedStdin = bufio.NewReader(strings.NewReader(input))
	t.Cleanup(func() { pipedStdin = prev })
}

func lastRequest(t *testing.T, requests []string) string {
	t.Helper()
	if len(requests) == 0 {
		t.Fatal("device saw no request")
	}
	return requests[len(requests)-1]
}

func TestGenerateKeyForceSendsPinToProdDeviceWithKey(t *testing.T) {
	sock, requests := serveKeyDevice(t, `{"hsm":{"status":{"state":"prodReady","mode":"prod","keyPresent":true}}}`)
	withPipedStdin(t, "hunter2pw\n")
	if err := cmdGenerateKey([]string{"--bridge", "unix:" + sock, "--timeout", "2s", "--force", "--yes"}); err != nil {
		t.Fatal(err)
	}
	got := lastRequest(t, requests())
	if !strings.Contains(got, `"force":true`) || !strings.Contains(got, `"pin":"hunter2pw"`) {
		t.Errorf("generateKey request lacks force or pin: %s", got)
	}
}

func TestGenerateKeyForceAsksNoPinWhereTheDeviceWantsNone(t *testing.T) {
	for name, status := range map[string]string{
		"dev":         `{"hsm":{"status":{"state":"devReady","mode":"dev","keyPresent":true}}}`,
		"prod no key": `{"hsm":{"status":{"state":"prodReady","mode":"prod","keyPresent":false}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			sock, requests := serveKeyDevice(t, status)
			// Nothing on stdin: a PIN prompt would fail the command.
			withPipedStdin(t, "")
			if err := cmdGenerateKey([]string{"--bridge", "unix:" + sock, "--timeout", "2s", "--force", "--yes"}); err != nil {
				t.Fatal(err)
			}
			if got := lastRequest(t, requests()); strings.Contains(got, `"pin"`) {
				t.Errorf("unexpected pin in request: %s", got)
			}
		})
	}
}

func TestGenerateKeyPhysicalRecoverySkipsPin(t *testing.T) {
	sock, requests := serveKeyDevice(t, `{"hsm":{"status":{"state":"prodReady","mode":"prod","keyPresent":true}}}`)
	withPipedStdin(t, "")
	if err := cmdGenerateKey([]string{"--bridge", "unix:" + sock, "--timeout", "2s", "--force", "--yes", "--physical-recovery"}); err != nil {
		t.Fatal(err)
	}
	if got := lastRequest(t, requests()); strings.Contains(got, `"pin"`) {
		t.Errorf("unexpected pin in request: %s", got)
	}
}
