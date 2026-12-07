package hsmproto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// topLevelKeys returns the top-level keys of a JSON object line, in order.
func topLevelKeys(t *testing.T, line []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("output is not a JSON object: %q (%v)", line, err)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("output %q: %v", line, err)
		}
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatalf("output %q: %v", line, err)
		}
	}
	if _, err := dec.Token(); err != nil { // closing brace
		t.Fatalf("output %q: %v", line, err)
	}
	return keys
}

// TestSignerLineHostileInputs feeds lines built to smuggle a management
// command past the bridge's firewall. Whatever SignerLine accepts must carry no
// top-level `hsm` key; the lines the device could read as management must be
// refused outright.
func TestSignerLineHostileInputs(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		wantErr bool
	}{
		// Plain management and case variants.
		{"plain hsm", `{"hsm":{"status":{}}}`, true},
		{"upper HSM", `{"HSM":{"status":{}}}`, true},
		{"mixed Hsm", `{"Hsm":{"status":{}}}`, true},
		{"mixed hSm", `{"hSm":{"status":{}}}`, true},
		{"long-s folds to s", `{"h` + "ſ" + `m":{"status":{}}}`, true},
		// Escaped key spellings decode to "hsm".
		{"fully escaped hsm", `{"hsm":{"status":{}}}`, true},
		{"partly escaped hsm", `{"hsm":{"status":{}}}`, true},
		{"escaped upper", `{"HSM":{"status":{}}}`, true},
		// Duplicates.
		{"duplicate hsm", `{"hsm":{},"hsm":{}}`, true},
		{"signer then hsm", `{"ping":{},"hsm":{"status":{}}}`, true},
		{"hsm then signer", `{"hsm":{"status":{}},"ping":{}}`, true},
		{"duplicate ping", `{"ping":{},"ping":{}}`, true},
		{"duplicate signSshKey", `{"signSshKey":{},"signSshKey":{"hsm":{}}}`, true},
		// Not a single object.
		{"array of objects", `[{"hsm":{"status":{}}}]`, true},
		{"empty array", `[]`, true},
		{"array of signer fields", `[null,null,{},null]`, true},
		{"bare string", `"hsm"`, true},
		{"number", `1`, true},
		{"null", `null`, true},
		{"empty line", ``, true},
		{"bom prefix", "\xef\xbb\xbf" + `{"ping":{}}`, true},
		{"bom prefix hsm", "\xef\xbb\xbf" + `{"hsm":{"status":{}}}`, true},
		{"second object", `{"ping":{}}{"hsm":{"status":{}}}`, true},
		{"second object after space", `{"ping":{}} {"hsm":{"status":{}}}`, true},
		{"trailing garbage", `{"ping":{}} x`, true},
		{"truncated", `{"ping":{}`, true},
		// Keys the device would ignore: dropped, never forwarded as hsm.
		{"invalid utf8 key", "{\"hs\xffm\":{\"status\":{}}}", false},
		{"lone surrogate key", `{"\ud800hsm":{"status":{}}}`, false},
		{"hsm with nul", `{"hsm\u0000":{"status":{}}}`, false},
		{"prefix key", `{"xhsm":{"status":{}}}`, false},
		{"padded key", `{" hsm":{"status":{}}}`, false},
		// hsm below the top level is a value, not a variant.
		{"nested in signSshKey", `{"signSshKey":{"hsm":{"status":{}},"ssh_key":"k"}}`, false},
		{"nested in ping", `{"ping":{"hsm":{"status":{}}}}`, false},
		{"hsm as string value", `{"ping":"hsm"}`, false},
		{"invalid utf8 value", "{\"signSshKey\":{\"key_id\":\"a\xffb\"}}", false},
		{"lone surrogate value", `{"signSshKey":{"key_id":"\ud800"}}`, false},
		{"legit sign", `{"signSshKey":{"ssh_key":"k","key_id":"i","principals":["p"],"validity":"1h"}}`, false},
		{"legit ping with whitespace", " \t{ \"ping\" : { } }\r", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := SignerLine([]byte(tt.line))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("accepted %q -> %q", tt.line, out)
				}
				if out != nil {
					t.Errorf("returned output %q alongside error %v", out, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected %q: %v", tt.line, err)
			}
			for _, k := range topLevelKeys(t, out) {
				if strings.EqualFold(k, "hsm") {
					t.Errorf("output %q has a top-level hsm key", out)
				}
			}
			if !json.Valid(out) && !strings.Contains(tt.name, "invalid utf8") {
				t.Errorf("output is not valid JSON: %q", out)
			}
		})
	}
}
