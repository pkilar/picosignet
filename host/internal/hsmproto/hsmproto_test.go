package hsmproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/pkilar/cerberus/messages"
)

// SignerLine refuses every key that is not a signer variant, so a variant added
// to cerberus would be refused at the bridge without this check.
func TestSignerVariantsMatchCerberus(t *testing.T) {
	rt := reflect.TypeFor[messages.Request]()
	for i := range rt.NumField() {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		if got := signerBodies[name]; got != rt.Field(i).Type.Elem() {
			t.Errorf("messages.Request field %q holds %v; signerBodies has %v", name, rt.Field(i).Type.Elem(), got)
		}
	}
	if len(signerBodies) != rt.NumField() {
		t.Errorf("signerBodies has %d variants, messages.Request %d", len(signerBodies), rt.NumField())
	}
}

func TestIsManagementLine(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{`{"hsm":{"status":{}}}`, true},
		{`{"hsm":{"unlock":{"pin":"x"}}}`, true},
		{`{"ping":{}}`, false},
		{`{"signSshKey":{"ssh_key":"x"}}`, false},
		{`{"getEnclaveMetrics":{}}`, false},
		{`{}`, true},
		// Fails closed: a line the firewall cannot read is refused.
		{`not json`, true},
		{``, true},
		{`{"hsm":null}`, true},
		// serde fills the request struct from an array by position; the fifth
		// element is `hsm`.
		{`[null,null,null,null,{"factoryReset":{"confirm":"ERASE"}}]`, true},
		// encoding/json matches keys in any case (last one wins), serde only
		// exactly. ſ (U+017F) folds to s.
		{`{"hsm":{"factoryReset":{"confirm":"ERASE"}},"HSM":null}`, true},
		{`{"hsm":{"factoryReset":{"confirm":"ERASE"}},"hſm":null}`, true},
		{`{"hsm":{"factoryReset":{"confirm":"ERASE"}},"hsm":null}`, true},
		// A JSON escape spells the same key.
		{`{"\u0068sm":{"status":{}}}`, true},
	}
	for _, tc := range cases {
		if got := IsManagementLine([]byte(tc.line)); got != tc.want {
			t.Errorf("IsManagementLine(%q) = %t, want %t", tc.line, got, tc.want)
		}
	}
}

func TestSignerLine(t *testing.T) {
	cases := []struct {
		line, want string
	}{
		{`{"ping":{}}`, `{"ping":{}}`},
		{` { "signSshKey" : { "ssh_key" : "x", "principals" : [ "a" ] } } `, `{"signSshKey":{"ssh_key":"x","principals":["a"]}}`},
		// Values reach the device unchanged: no HTML escaping.
		{`{"signSshKey":{"key_id":"<a&b>"}}`, `{"signSshKey":{"key_id":"<a&b>"}}`},
		{`{"getEnclaveMetrics":{}}`, `{"getEnclaveMetrics":{}}`},
		{`{"loadKeySigner":{"credentials":{}}}`, `{"loadKeySigner":{"credentials":{}}}`},
	}
	for _, tc := range cases {
		got, err := SignerLine([]byte(tc.line))
		if err != nil || string(got) != tc.want {
			t.Errorf("SignerLine(%q) = %q, %v; want %q", tc.line, got, err, tc.want)
		}
	}
}

func TestSignerLineRejects(t *testing.T) {
	management := []string{
		`{"hsm":{"status":{}}}`,
		`{"hsm":null}`,
		`{"ping":{},"hsm":{"status":{}}}`,
		`{"HSM":{"status":{}}}`,
		`{"hsm":{"factoryReset":{"confirm":"ERASE"}},"HSM":null}`,
		`{"hsm":{"factoryReset":{"confirm":"ERASE"}},"Hsm":null}`,
		`{"hsm":{"factoryReset":{"confirm":"ERASE"}},"hſm":null}`,
		`{"\u0068sm":{"status":{}}}`,
	}
	for _, line := range management {
		if _, err := SignerLine([]byte(line)); !errors.Is(err, ErrManagementLine) {
			t.Errorf("SignerLine(%q) error = %v, want ErrManagementLine", line, err)
		}
	}

	malformed := []string{
		// Keys the bridge used to drop, and requests that named no one command.
		`{"ping":{},"extra":{"hsm":{}}}`,
		`{"ping":{},"x":1,"x":2}`,
		`{"ping":{"hsm":{"status":{}}}}`,
		`{"Ping":{}}`,
		`{}`,
		`{"getEnclaveMetrics":{},"loadKeySigner":{"credentials":{}}}`,
		``,
		`not json`,
		`null`,
		`"ping"`,
		`[null,null,null,null,{"factoryReset":{"confirm":"ERASE"}}]`,
		`{"ping":{}`,
		`{"ping":{},}`,
		`{"ping" {}}`,
		`{"ping":{}} {"hsm":{"status":{}}}`,
		`{"ping":{}}x`,
		`{"ping":{},"ping":{}}`,
	}
	for _, line := range malformed {
		got, err := SignerLine([]byte(line))
		if err == nil || errors.Is(err, ErrManagementLine) {
			t.Errorf("SignerLine(%q) = %q, %v; want a parse error", line, got, err)
		}
	}
}

// FuzzSignerLine checks that whatever SignerLine accepts becomes one JSON
// object on one line, holding only signer-path variants, and that the result
// is a fixed point.
func FuzzSignerLine(f *testing.F) {
	for _, s := range []string{
		`{"ping":{}}`,
		`{"signSshKey":{"ssh_key":"x","principals":["a"]}}`,
		`{"Ping":{},"ping":{},"x":[1,{"y":null}]}`,
		`[null,null,null,null,{"status":{}}]`,
		`{"hsm":{"status":{}},"HSM":null}`,
		`{}`,
		`{"ping":{},"hſm":{}}`,
		"{\r\n\"ping\"\n:\t{}}",
		"{\"ping\":{}}\x00",
		"\xef\xbb\xbf{\"ping\":{}}",
		"{\"signSshKey\":{\"key_id\":\"a\xffb\"}}",
	} {
		f.Add([]byte(s))
	}
	for _, c := range firewallCases {
		if len(c.line) < 1024 {
			f.Add([]byte(c.line))
		}
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		out, err := SignerLine(line)
		if err != nil {
			if out != nil {
				t.Fatalf("SignerLine(%q) returned %q with error %v", line, out, err)
			}
			return
		}
		checkForwarded(t, line, out)
		var m map[string]json.RawMessage
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("SignerLine(%q) = %q, which is not a JSON object: %v", line, out, err)
		}
		if len(m) != 1 || len(out) > len(line) {
			t.Fatalf("SignerLine(%q) = %q, want one operation, no longer than the request", line, out)
		}
		for k := range m {
			if signerBodies[k] == nil {
				t.Fatalf("SignerLine(%q) = %q, which keeps key %q", line, out, k)
			}
		}
		if bytes.ContainsAny(out, "\r\n") {
			t.Fatalf("SignerLine(%q) = %q, which spans lines", line, out)
		}
		if again, err := SignerLine(out); err != nil || !bytes.Equal(again, out) {
			t.Fatalf("SignerLine(%q) = %q, %v; want the same line back", out, again, err)
		}
	})
}

func TestRecoveryRequestsDoNotMarshalForce(t *testing.T) {
	for _, r := range []*Request{
		{FactoryReset: &FactoryResetReq{Confirm: "ERASE"}},
		{RebootBootloader: &RebootBootloader{}},
	} {
		b, err := r.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "force") {
			t.Fatalf("recovery request unexpectedly contains force: %s", b)
		}
	}
}

func TestRequestMarshal(t *testing.T) {
	r := &Request{SetTime: &SetTimeReq{UnixSeconds: 1700000000}}
	b, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"hsm":{"setTime":{"unixSeconds":1700000000}}}`
	if string(b) != want {
		t.Errorf("Marshal = %s, want %s", b, want)
	}
}

// What cerberus marshals from its own types is accepted as it is, so refusing
// unknown fields costs its requests nothing.
func TestSignerLineAcceptsWhatCerberusMarshals(t *testing.T) {
	for name, req := range map[string]messages.Request{
		"loadKeySigner": {LoadKeySigner: &messages.LoadKeySignerRequest{
			Credentials: messages.Credentials{AccessKeyId: "a", SecretAccessKey: "s", Token: "t"},
		}},
		"signSshKey": {SignSshKey: &messages.EnclaveSigningRequest{
			SSHKey: "ssh-ed25519 AAAA", KeyID: "i", Principals: []string{"p"}, Validity: "5m",
			Permissions:      map[string]string{"permit-pty": ""},
			CustomAttributes: map[string]string{"a@b": "c"},
			CriticalOptions:  map[string]string{"force-command": "/bin/true"},
		}},
		"signSshKey, zero":  {SignSshKey: &messages.EnclaveSigningRequest{}},
		"ping":              {Ping: &messages.PingRequest{}},
		"getEnclaveMetrics": {GetEnclaveMetrics: &messages.GetEnclaveMetricsRequest{}},
	} {
		line, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := SignerLine(line); err != nil || !bytes.Equal(got, line) {
			t.Errorf("%s: SignerLine(%s) = %s, %v", name, line, got, err)
		}
	}
}

// An hsm key is reported as management even behind another fault, and a
// refusal quotes only the start of a long key.
func TestSignerLineRefusalDetails(t *testing.T) {
	for _, line := range []string{
		`{"junk":1,"hsm":{}}`,
		`{"ping":{},"signSshKey":{},"HSM":{}}`,
		`{"ping":{},"ping":{},"hsm":{}}`,
		`{"ping":1,"hsm":{}}`,
	} {
		if _, err := SignerLine([]byte(line)); !errors.Is(err, ErrManagementLine) {
			t.Errorf("SignerLine(%q) error = %v, want ErrManagementLine", line, err)
		}
	}
	long := strings.Repeat("k", 10000)
	for _, line := range []string{
		`{"` + long + `":1}`,
		`{"signSshKey":{"` + long + `":1}}`,
		`{"signSshKey":{"permissions":{"` + long + `":"","` + long + `":""}}}`,
	} {
		if _, err := SignerLine([]byte(line)); err == nil || len(err.Error()) > 200 {
			t.Errorf("error = %.300v (%d bytes)", err, len(fmt.Sprint(err)))
		}
	}
}

func TestStatusDecodesPhysicalRecovery(t *testing.T) {
	for line, want := range map[string]bool{
		`{"hsm":{"status":{"physicalRecovery":true}}}`:  true,
		`{"hsm":{"status":{"physicalRecovery":false}}}`: false,
		`{"hsm":{"status":{}}}`:                         false, // older firmware
	} {
		var r Response
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if got := r.Hsm.Status.PhysicalRecovery; got != want {
			t.Errorf("%s: PhysicalRecovery = %t", line, got)
		}
	}
}

func TestStatusDecodesLegacyRecords(t *testing.T) {
	for line, want := range map[string]bool{
		`{"hsm":{"status":{"legacyRecords":true}}}`:  true,
		`{"hsm":{"status":{"legacyRecords":false}}}`: false,
		`{"hsm":{"status":{}}}`:                      false, // omitted when false, and by older firmware
	} {
		var r Response
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if got := r.Hsm.Status.LegacyRecords; got != want {
			t.Errorf("%s: LegacyRecords = %t", line, got)
		}
	}
}
