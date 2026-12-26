package hsmproto

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// simulator returns the hsm-sim binary: the one PICOSIGNET_SIM names, or else
// the workspace's, built here the way the bridge tests build it. It never
// skips: a parity test that silently does not run proves nothing.
func simulator(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("PICOSIGNET_SIM"); bin != "" {
		if _, err := os.Stat(bin); err != nil {
			t.Fatalf("PICOSIGNET_SIM: %v", err)
		}
		return bin
	}
	// Build once; cheap if already current.
	build := exec.Command("cargo", "build", "-p", "hsm-sim")
	build.Dir = "../../.."
	build.Stdout = os.Stderr
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("building hsm-sim: %v", err)
	}
	bin, err := filepath.Abs("../../../target/debug/hsm-sim")
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

// simRun feeds a fresh provisioned simulator one request between two looks at
// its status and CA key, and returns the request's reply and both looks.
func simRun(t *testing.T, bin string, line []byte) (reply map[string]json.RawMessage, before, after string) {
	t.Helper()
	cmd := exec.Command(bin, "--fixed-time", "1766700000")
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
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	r := bufio.NewReader(stdout)
	ask := func(req []byte) []byte {
		t.Helper()
		if _, err := io.WriteString(stdin, string(req)+"\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("simulator gave no reply to %.200q: %v", req, err)
		}
		return bytes.TrimSpace(resp)
	}
	look := func() string {
		t.Helper()
		var st struct {
			Hsm struct {
				Status map[string]any `json:"status"`
			} `json:"hsm"`
		}
		raw := ask([]byte(`{"hsm":{"status":{}}}`))
		if err := json.Unmarshal(raw, &st); err != nil || st.Hsm.Status == nil {
			t.Fatalf("status reply %s: %v", raw, err)
		}
		// These two move on their own.
		delete(st.Hsm.Status, "uptimeMs")
		delete(st.Hsm.Status, "heapFreeBytes")
		b, err := json.Marshal(st.Hsm.Status)
		if err != nil {
			t.Fatal(err)
		}
		return string(b) + string(ask([]byte(`{"hsm":{"getPublicKey":{}}}`)))
	}
	ask([]byte(`{"hsm":{"init":{"mode":"dev"}}}`))
	ask([]byte(`{"hsm":{"generateKey":{}}}`))
	before = look()
	raw := ask(line)
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatalf("reply to %.200q is not a JSON object: %.200q", line, raw)
	}
	return reply, before, look()
}

// The bridge filter and the device parser are written in different languages.
// Every line the filter lets through must be a signer request to the device
// too: never answered as management, never changing the device, and refused
// unless it names exactly one variant.
func TestDeviceNeverRunsManagementFromAnAcceptedSignerLine(t *testing.T) {
	bin := simulator(t)

	// Control: the same observation does notice a management command.
	reply, before, after := simRun(t, bin, []byte(`{"hsm":{"factoryReset":{"confirm":"ERASE"}}}`))
	if _, ok := reply["hsm"]; !ok || before == after {
		t.Fatalf("control: factoryReset not observed (reply %s)", reply)
	}

	lines := append([]firewallCase(nil), firewallCases...)
	lines = append(lines,
		firewallCase{name: "invalid utf8 key", line: "{\"hs\xffm\":{\"status\":{}},\"ping\":{}}"},
		firewallCase{name: "lone surrogate key", line: `{"` + bsu + `d800hsm":{"status":{}}}`},
		firewallCase{name: "key with escaped NUL", line: `{"hsm` + bsu + `0000":{"status":{}}}`},
		firewallCase{name: "invalid utf8 value", line: "{\"signSshKey\":{\"key_id\":\"a\xffb\"}}"},
		firewallCase{name: "lone surrogate value", line: `{"signSshKey":{"key_id":"` + bsu + `d800"}}`},
		firewallCase{name: "hsm text inside a string", line: `{"signSshKey":{"key_id":"\"},\"hsm\":{\"factoryReset\":{\"confirm\":\"ERASE\"}}"}}`},
	)
	accepted := 0
	for _, tc := range lines {
		out, err := SignerLine([]byte(tc.line))
		if err != nil {
			continue
		}
		accepted++
		t.Run(tc.name, func(t *testing.T) {
			reply, before, after := simRun(t, bin, out)
			if _, ok := reply["hsm"]; ok {
				t.Fatalf("device answered %.200q as management", out)
			}
			if before != after {
				t.Fatalf("%.200q changed the device:\n%s\n%s", out, before, after)
			}
			if _, refused := reply["error"]; len(topLevelKeys(t, out)) != 1 && !refused {
				t.Fatalf("device accepted %.200q, which does not name exactly one variant: %s", out, reply)
			}
		})
	}
	if accepted < 15 {
		t.Fatalf("only %d lines were accepted; the table no longer exercises the device", accepted)
	}
}
