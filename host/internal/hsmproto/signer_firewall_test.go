package hsmproto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// compactJSON returns v without insignificant whitespace.
func compactJSON(t *testing.T, v []byte) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, v); err != nil {
		t.Fatalf("compacting %q: %v", v, err)
	}
	return b.String()
}

// checkForwarded asserts what must hold for every line SignerLine accepts: the
// device gets one line, no longer than the client's, that is a canonical
// re-serialization of the client's one signer operation and nothing else.
func checkForwarded(t *testing.T, in, out []byte) {
	t.Helper()
	if i := bytes.IndexAny(out, "\r\n\x00"); i >= 0 {
		t.Fatalf("SignerLine(%q) = %q, which holds a raw CR, LF or NUL at %d", in, out, i)
	}
	if len(out) > len(in) {
		t.Fatalf("SignerLine(%q) = %q, which is longer than the request", in, out)
	}
	keys := topLevelKeys(t, out)
	var sent, got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("SignerLine(%q) = %q: %v", in, out, err)
	}
	if len(keys) != len(got) {
		t.Fatalf("SignerLine(%q) = %q, which repeats a key", in, out)
	}
	if err := json.Unmarshal(in, &sent); err != nil {
		t.Fatalf("SignerLine accepted %q, which encoding/json refuses: %v", in, err)
	}
	for k := range sent {
		if strings.EqualFold(k, "hsm") {
			t.Fatalf("SignerLine accepted %q, which has key %q", in, k)
		}
	}
	if len(keys) != 1 || len(sent) != 1 || signerBodies[keys[0]] == nil {
		t.Fatalf("SignerLine(%q) = %q, want exactly the request's one operation", in, out)
	}
	// Rebuilding from that operation alone must give the same bytes.
	v, ok := sent[keys[0]]
	if !ok {
		t.Fatalf("SignerLine(%q) = %q invents key %q", in, out, keys[0])
	}
	if w := `{"` + keys[0] + `":` + compactJSON(t, v) + "}"; string(out) != w {
		t.Fatalf("SignerLine(%q) = %q, want the canonical rebuild %q", in, out, w)
	}
}

// bsu is a backslash followed by u: the start of a JSON escape.
const bsu = "\x5cu"

// firewallCase is a request line and the exact line the device may receive for
// it; an empty want means the line must be refused.
type firewallCase struct {
	name, line, want string
}

var (
	deepArray = strings.Repeat("[", 9000) + strings.Repeat("]", 9000)

	firewallCases = []firewallCase{
		// Refused: an hsm key in any spelling.
		{"HſM with long s", `{"HſM":{"status":{}}}`, ""},
		{"escaped long s", `{"h` + bsu + `017fm":{"status":{}}}`, ""},
		{"hSM array value after unknown keys", `{"x":1,"ping":{},"y":[],"hSM":[0]}`, ""},
		{"hsm number value", `{"HSM":0,"ping":{}}`, ""},
		{"hsm string value", `{"ping":{},"hsM":""}`, ""},
		// Refused: not exactly one JSON object.
		{"nested arrays", `[[{"hsm":{"status":{}}}]]`, ""},
		{"whitespace only", " \t ", ""},
		{"objects joined by LF", "{\"ping\":{}}\n{\"hsm\":{}}", ""},
		{"objects joined by CR", "{\"ping\":{}}\r{\"hsm\":{}}", ""},
		{"objects joined by comma", `{"ping":{}},{"hsm":{}}`, ""},
		{"leading NUL", "\x00" + `{"ping":{}}`, ""},
		{"NUL inside object", "{\"ping\":{}\x00}", ""},
		{"trailing NUL", `{"ping":{}}` + "\x00", ""},
		{"raw LF inside string", "{\"ping\":\"a\nb\"}", ""},
		{"raw CR inside string", "{\"ping\":\"a\rb\"}", ""},
		{"nesting beyond encoding/json's limit", `{"ping":{},"x":` + strings.Repeat("[", 20000) + strings.Repeat("]", 20000) + `}`, ""},
		// Refused: the same signer variant twice.
		{"null then object ping", `{"ping":null,"ping":{}}`, ""},
		{"ping and escaped ping", `{"ping":{},"` + bsu + `0070ing":{}}`, ""},
		{"duplicate loadKeySigner", `{"loadKeySigner":{},"loadKeySigner":{}}`, ""},
		{"duplicate getEnclaveMetrics", `{"getEnclaveMetrics":{},"x":0,"getEnclaveMetrics":{}}`, ""},

		// Refused: a body that is not an object, or no operation at all.
		{"null variant", `{"ping":null}`, ""},
		{"string variant", `{"signSshKey":"hsm"}`, ""},
		{"number variant", `{"loadKeySigner":1}`, ""},
		{"array variant", `{"signSshKey":[{"hsm":{}}]}`, ""},
		{"deep nesting", `{"ping":` + deepArray + `}`, ""},
		{"empty object", `{ }`, ""},
		// Refused: more than one operation.
		{"two variants", `{"ping":{},"signSshKey":{}}`, ""},
		{"null beside a variant", `{"signSshKey":null,"ping":{}}`, ""},
		// Refused: keys the device would not act on, at any level.
		{"hsm inside a variant", `{"loadKeySigner":{"hsm":{"factoryReset":{"confirm":"ERASE"}}}}`, ""},
		{"field in ping", `{"ping":{"n":123456789012345678901234567890,"e":1e999999}}`, ""},
		{"field in getEnclaveMetrics", `{"getEnclaveMetrics":{"x":null}}`, ""},
		{"long s and Kelvin look-alikes", `{"ſignSshKey":{},"signSsh` + "\u212A" + `ey":{},"ping":{}}`, ""},
		{"signer keys in other cases", `{"PING":{},"SignSshKey":{},"LOADKEYSIGNER":{}}`, ""},
		{"unknown keys and values", `{"CANARY":"CANARY","setTime":{"unixSeconds":1},"ping":{},"z":["CANARY"]}`, ""},
		{"misspelt critical options", `{"signSshKey":{"ssh_key":"k","criticalOptions":{"force-command":"x"}}}`, ""},
		{"singular critical option", `{"signSshKey":{"ssh_key":"k","critical_option":{"force-command":"x"}}}`, ""},
		{"critical options outside the body", `{"signSshKey":{"ssh_key":"k"},"critical_options":{"force-command":"x"}}`, ""},
		{"critical options in another case", `{"signSshKey":{"ssh_key":"k","Critical_Options":{"force-command":"x"}}}`, ""},
		{"long s in a field", `{"signSshKey":{"ſsh_key":"k"}}`, ""},
		{"two keys folding to one field", `{"signSshKey":{"key_id":"a","Key_ID":"b"}}`, ""},
		{"folding keys, exact one last", `{"signSshKey":{"KEY_ID":"b","key_id":"a"}}`, ""},
		{"duplicate field", `{"signSshKey":{"key_id":"a","key_id":"b"}}`, ""},
		{"duplicate escaped field", `{"signSshKey":{"key_id":"a","` + bsu + `006bey_id":"b"}}`, ""},
		{"duplicate map key", `{"signSshKey":{"critical_options":{"a":"1","a":"2"}}}`, ""},
		{"unknown credential field", `{"loadKeySigner":{"credentials":{"AccessKeyId":"a","Expiry":"b"}}}`, ""},
		{"credential field in another case", `{"loadKeySigner":{"credentials":{"accessKeyId":"a"}}}`, ""},
		{"object for a string", `{"signSshKey":{"key_id":{"a":1}}}`, ""},
		{"object in the principals", `{"signSshKey":{"principals":[{"name":"root"}]}}`, ""},
		{"object as a map value", `{"signSshKey":{"permissions":{"a":{"b":""}}}}`, ""},
		{"array for a map", `{"signSshKey":{"permissions":["permit-pty"]}}`, ""},

		// Forwarded: one operation, rewritten without the whitespace.
		{"escaped signer key", `{"` + bsu + `0070ing":{}}`, `{"ping":{}}`},
		{"raw line breaks between tokens", "{\r\n\"ping\"\n:\t{\n}\r}\n", `{"ping":{}}`},
		{"escapes stay escaped", `{"signSshKey":{"key_id":"\n\r` + bsu + `0000"}}`, `{"signSshKey":{"key_id":"\n\r` + bsu + `0000"}}`},
		{"every signing field", `{"signSshKey":{"ssh_key":"k","key_id":"i","principals":["a","b"],"validity":"1h","permissions":{"permit-pty":""},"custom_attributes":{"x@y":"z"},"critical_options":{"force-command":"<a&b>"}}}`, `{"signSshKey":{"ssh_key":"k","key_id":"i","principals":["a","b"],"validity":"1h","permissions":{"permit-pty":""},"custom_attributes":{"x@y":"z"},"critical_options":{"force-command":"<a&b>"}}}`},
		{"map keys are free", `{"signSshKey":{"permissions":{"hsm":"","HSM":""}}}`, `{"signSshKey":{"permissions":{"hsm":"","HSM":""}}}`},
		{"null fields", `{"signSshKey":{"principals":null,"permissions":null}}`, `{"signSshKey":{"principals":null,"permissions":null}}`},
		{"number for a string", `{"signSshKey":{"validity":1e999999}}`, `{"signSshKey":{"validity":1e999999}}`},
		{"credentials", `{"loadKeySigner":{"credentials":{"AccessKeyId":"a","SecretAccessKey":"s","Token":"t"}}}`, `{"loadKeySigner":{"credentials":{"AccessKeyId":"a","SecretAccessKey":"s","Token":"t"}}}`},
		{"no credentials", `{"loadKeySigner":{}}`, `{"loadKeySigner":{}}`},
		{"metrics", ` {"getEnclaveMetrics" : {} } `, `{"getEnclaveMetrics":{}}`},
		{"ping", `{"ping":{}}`, `{"ping":{}}`},
		{"signing without options", `{"signSshKey":{"ssh_key":"k","principals":["a"],"validity":"5m"}}`, `{"signSshKey":{"ssh_key":"k","principals":["a"],"validity":"5m"}}`},
		{"surrounding whitespace", " \t{ \"ping\" : { } }\r", `{"ping":{}}`},
		{"trailing newline", "{\"signSshKey\":{}}\n", `{"signSshKey":{}}`},
	}
)

// The device may only ever see the canonical rebuild of a request, or nothing.
func TestSignerLineForwardsExactlyTheCanonicalRebuild(t *testing.T) {
	for _, tc := range firewallCases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := SignerLine([]byte(tc.line))
			if tc.want == "" {
				if err == nil || out != nil {
					t.Fatalf("SignerLine = %.200q, %v; want a refusal", out, err)
				}
				return
			}
			if err != nil || string(out) != tc.want {
				t.Fatalf("SignerLine = %.200q, %v; want %.200q", out, err, tc.want)
			}
			checkForwarded(t, []byte(tc.line), out)
		})
	}
}
