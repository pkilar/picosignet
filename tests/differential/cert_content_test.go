// Certificate content: what the device signs is what was asked for, and nothing
// more. Every certificate here is also checked byte for byte against
// x/crypto/ssh (extractCert) and its CA signature verified.
package differential

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const certNow = int64(1700000000)

// certFor signs req and returns the parsed certificate after the byte-identity
// and CA-signature checks.
func certFor(t *testing.T, s *session, caPub ssh.PublicKey, req string) *ssh.Certificate {
	t.Helper()
	cert := extractCert(t, s.call(req))
	verifyCASignature(t, cert, caPub)
	return cert
}

// wantRefused asserts a top-level error and no certificate, and returns the
// error text.
func wantRefused(t *testing.T, resp map[string]any) string {
	t.Helper()
	msg, ok := resp["error"].(string)
	if _, signed := resp["signSshKey"]; signed || !ok || msg == "" {
		t.Fatalf("request was not refused: %v", resp)
	}
	return msg
}

func cutString(t *testing.T, b []byte) (s, rest []byte) {
	t.Helper()
	if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
		t.Fatalf("malformed SSH string at %x", b)
	}
	n := binary.BigEndian.Uint32(b)
	return b[4 : 4+n], b[4+n:]
}

// wireStrings splits a run of SSH strings, failing on any malformed tail.
func wireStrings(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) > 0 {
		var s []byte
		s, b = cutString(t, b)
		out = append(out, s)
	}
	return out
}

// The expectations are read from the raw wire bytes, independently of the
// x/crypto parser: sshd requires option and extension names in strictly
// increasing byte order, the principal list is exactly the requested one, and
// the reserved field stays empty.
func TestCertificateWireFieldsAreExactlyTheRequestInSSHOrder(t *testing.T) {
	s, caPub := provisionDev(t, certNow)

	hundred := make([]string, 100)
	for i := range hundred {
		hundred[i] = "p" + itoa(int64(99-i)) // deliberately not sorted
	}

	cases := []struct {
		name                string
		keyID               string
		principals          []string
		perms, custom, crit map[string]string
	}{
		{name: "nil-maps", keyID: "kid", principals: []string{"alice"}},
		{name: "empty-maps", keyID: "kid", principals: []string{"alice"},
			perms: map[string]string{}, custom: map[string]string{}, crit: map[string]string{}},
		{name: "principal-order-and-duplicates-kept", keyID: "kid",
			principals: []string{"zed", "alice", "zed", "Alice"}},
		{name: "separators-do-not-split-a-principal", keyID: "kid",
			principals: []string{"alice,root", "bob root", " padded ", `a"],"b`}},
		{name: "unicode-and-quoting-in-identity", keyID: ` ké "y" \ <&> `, principals: []string{"jürgen", "用户"}},
		{name: "hundred-principals", keyID: "kid", principals: hundred},
		{name: "unsorted-maps-with-values", keyID: "kid", principals: []string{"a"},
			perms: map[string]string{
				"permit-user-rc": "", "permit-pty": "", "permit-port-forwarding": "",
				"permit-agent-forwarding": "", "permit-X11-forwarding": "", "no-touch-required": "",
			},
			custom: map[string]string{"zz@example.com": "last", "Aa@example.com": "first", "login@example.com": "alice"},
			crit: map[string]string{
				"verify-required": "", "source-address": "10.0.0.0/8,192.0.2.1/32",
				"force-command": `/bin/echo "hi there"`,
			}},
	}

	userKey := ed25519Key(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := certFor(t, s, caPub, signReq(userKey, tc.keyID, tc.principals, "1h", tc.perms, tc.custom, tc.crit))

			b := cert.Marshal() // identical to the device's bytes (certFor)
			next := func() []byte {
				t.Helper()
				var f []byte
				f, b = cutString(t, b)
				return f
			}
			fixed := func(n int) []byte {
				t.Helper()
				if len(b) < n {
					t.Fatal("certificate truncated")
				}
				f := b[:n]
				b = b[n:]
				return f
			}

			if got := string(next()); got != ssh.CertAlgoED25519v01 {
				t.Errorf("certificate algorithm = %q", got)
			}
			if got := len(next()); got != 32 {
				t.Errorf("nonce is %d bytes, want 32", got)
			}
			next()   // ed25519 public key
			fixed(8) // serial
			if got := binary.BigEndian.Uint32(fixed(4)); got != ssh.UserCert {
				t.Errorf("cert type = %d, want user", got)
			}
			if got := string(next()); got != tc.keyID {
				t.Errorf("key id = %q, want %q", got, tc.keyID)
			}
			var principals []string
			for _, p := range wireStrings(t, next()) {
				principals = append(principals, string(p))
			}
			if !slices.Equal(principals, tc.principals) {
				t.Errorf("principals = %q, want %q", principals, tc.principals)
			}
			fixed(16) // validity window, covered by the validity table

			wantExt := map[string]string{}
			maps.Copy(wantExt, tc.perms)
			maps.Copy(wantExt, tc.custom)
			for _, m := range []struct {
				what string
				want map[string]string
			}{{"critical options", tc.crit}, {"extensions", wantExt}} {
				tuples := wireStrings(t, next())
				if len(tuples)%2 != 0 {
					t.Fatalf("%s: odd number of strings", m.what)
				}
				got := map[string]string{}
				prev := ""
				for i := 0; i < len(tuples); i += 2 {
					name, data := string(tuples[i]), tuples[i+1]
					if i > 0 && name <= prev {
						t.Errorf("%s: %q does not sort after %q", m.what, name, prev)
					}
					prev = name
					value := ""
					if len(data) > 0 { // non-empty data is itself one string
						inner, rest := cutString(t, data)
						if len(rest) != 0 || len(inner) == 0 {
							t.Fatalf("%s: %q has malformed data %x", m.what, name, data)
						}
						value = string(inner)
					}
					got[name] = value
				}
				if !maps.Equal(got, m.want) {
					t.Errorf("%s = %q, want %q", m.what, got, m.want)
				}
			}
			if got := next(); len(got) != 0 {
				t.Errorf("reserved = %x, want empty", got)
			}
			if got := next(); !bytes.Equal(got, caPub.Marshal()) {
				t.Error("signature key is not the device CA key")
			}
			next() // signature, verified by certFor
			if len(b) != 0 {
				t.Errorf("%d bytes after the signature", len(b))
			}
		})
	}
}

// The consumer's own checker accepts the certificate for the requested
// principals and window, and for nothing else.
func TestCertCheckerAcceptsOnlyRequestedPrincipalsAndWindow(t *testing.T) {
	s, caPub := provisionDev(t, certNow)
	cert := certFor(t, s, caPub, signReq(ed25519Key(t), "k", []string{"alice", "bob"}, "1h",
		nil, nil, map[string]string{"force-command": "/bin/true"}))

	checkAt := func(unix int64, principal string) error {
		c := &ssh.CertChecker{
			SupportedCriticalOptions: []string{"force-command"},
			Clock:                    func() time.Time { return time.Unix(unix, 0) },
		}
		return c.CheckCert(principal, cert)
	}
	for _, p := range []string{"alice", "bob"} {
		if err := checkAt(certNow, p); err != nil {
			t.Errorf("principal %q refused: %v", p, err)
		}
	}
	for _, p := range []string{"root", "alic", "alice,bob", ""} {
		if checkAt(certNow, p) == nil {
			t.Errorf("principal %q accepted", p)
		}
	}
	if checkAt(certNow-301, "alice") == nil {
		t.Error("accepted before the backdated start")
	}
	if checkAt(certNow+3600, "alice") == nil {
		t.Error("accepted at expiry")
	}
}

// An empty principal list means "any principal" to OpenSSH, so no spelling of
// it may be signed.
func TestNoCertificateWithoutANamedPrincipal(t *testing.T) {
	s, _ := provisionDev(t, certNow)
	key := ed25519Key(t)
	for name, principals := range map[string]any{
		"omitted":          nil,
		"null":             json.RawMessage("null"),
		"empty":            []string{},
		"empty-string":     []string{""},
		"spaces":           []string{"  "},
		"tab-newline":      []string{"\t\r\n"},
		"no-break-space":   []string{"\xc2\xa0"},
		"blank-after-name": []string{"alice", ""},
		"null-element":     json.RawMessage(`[null]`),
	} {
		t.Run(name, func(t *testing.T) {
			req := map[string]any{"ssh_key": key, "key_id": "k", "validity": "1h"}
			if name != "omitted" {
				req["principals"] = principals
			}
			line, err := json.Marshal(map[string]any{"signSshKey": req})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, s.call(string(line)))
		})
	}
}

func TestValidityWindowIsBackdatedRoundedUpAndCappedAt24h(t *testing.T) {
	s, caPub := provisionDev(t, certNow)
	key := ed25519Key(t)

	for validity, secs := range map[string]uint64{
		"1ns":                 1,
		"500ms":               1,
		"1s":                  1,
		"1.5s":                2,
		"1m30.000000001s":     91,
		".5h":                 1800,
		"+90m":                5400,
		"1h0m0.5s":            3601,
		"23h59m59.999999999s": 86400,
		"24h":                 86400,
		"1440m":               86400,
		"23h59m60s":           86400,
	} {
		t.Run("signed/"+validity, func(t *testing.T) {
			cert := certFor(t, s, caPub, signReq(key, "k", []string{"a"}, validity, nil, nil, nil))
			if cert.ValidAfter != uint64(certNow)-300 {
				t.Errorf("ValidAfter = %d, want now-300", cert.ValidAfter)
			}
			if cert.ValidBefore != uint64(certNow)+secs {
				t.Errorf("ValidBefore = now+%d, want now+%d", int64(cert.ValidBefore)-certNow, secs)
			}
		})
	}

	for _, validity := range []string{
		"0", "0s", "-0s", "0.0000000001s", "-1ns", "-1h",
		"24h0m0.000000001s", "86400000000001ns", "25h", "24h1s", "1d", "3600",
		"9999999999999999999h", "1h ", "",
	} {
		t.Run("refused/"+validity, func(t *testing.T) {
			wantRefused(t, s.call(signReq(key, "k", []string{"a"}, validity, nil, nil, nil)))
		})
	}
}

func TestSerialAndNonceAreFreshForIdenticalRequests(t *testing.T) {
	s, caPub := provisionDev(t, certNow)
	req := signReq(ed25519Key(t), "k", []string{"a"}, "1h", nil, nil, nil)

	serials, nonces := map[uint64]bool{}, map[string]bool{}
	for range 8 {
		cert := certFor(t, s, caPub, req)
		if len(cert.Nonce) != 32 {
			t.Fatalf("nonce is %d bytes, want 32", len(cert.Nonce))
		}
		if serials[cert.Serial] || nonces[string(cert.Nonce)] {
			t.Fatalf("serial %d or nonce %x repeated", cert.Serial, cert.Nonce)
		}
		serials[cert.Serial], nonces[string(cert.Nonce)] = true, true
	}
}

func TestExtensionCollisionBetweenPermissionsAndCustomAttributesIsRefused(t *testing.T) {
	s, _ := provisionDev(t, certNow)
	key := ed25519Key(t)
	for _, custom := range []string{"", "other"} {
		got := wantRefused(t, s.call(signReq(key, "k", []string{"a"}, "1h",
			map[string]string{"permit-pty": ""}, map[string]string{"permit-pty": custom}, nil)))
		want := `invalid request: key "permit-pty" present in both permissions and custom_attributes`
		if got != want {
			t.Errorf("error = %q, want %q", got, want)
		}
	}
}

// blobKey builds an authorized_keys line of type name from raw wire fields.
func blobKey(name string, fields any) string {
	blob := ssh.Marshal(struct{ Name string }{name})
	blob = append(blob, ssh.Marshal(fields)...)
	return name + " " + base64.StdEncoding.EncodeToString(blob)
}

func TestUncertifiableSubjectKeysAreRefused(t *testing.T) {
	s, _ := provisionDev(t, certNow)

	// Every certificate algorithm, using certificates this CA just issued: a
	// certificate must never be re-certified.
	cases := map[string]string{}
	for name, key := range map[string]string{
		"ed25519":   ed25519Key(t),
		"rsa":       rsaKey(t, 2048),
		"ecdsa-256": ecdsaKey(t, elliptic.P256()),
		"ecdsa-384": ecdsaKey(t, elliptic.P384()),
		"ecdsa-521": ecdsaKey(t, elliptic.P521()),
	} {
		resp := s.call(signReq(key, "k", []string{"a"}, "1h", nil, nil, nil))
		extractCert(t, resp)
		line := resp["signSshKey"].(map[string]any)["signed_key"].(string)
		cases["cert-as-subject/"+name] = line
		// The same certificate blob declared as its underlying key type.
		cases["cert-blob-under-plain-name/"+name] = strings.Fields(key)[0] + " " + strings.Fields(line)[1]
	}

	ed := make([]byte, 32)
	cases["sk-ed25519"] = blobKey("sk-ssh-ed25519@openssh.com", struct {
		Pk  []byte
		App string
	}{ed, "ssh:"})
	cases["sk-ecdsa"] = blobKey("sk-ecdsa-sha2-nistp256@openssh.com", struct {
		Curve string
		Q     []byte
		App   string
	}{"nistp256", append([]byte{4}, make([]byte, 64)...), "ssh:"})
	cases["dsa"] = blobKey("ssh-dss",
		struct{ P, Q, G, Y *big.Int }{big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)})
	cases["unknown-type"] = blobKey("ssh-ed448", struct{ Pk []byte }{ed})
	cases["options-prefix"] = `command="/bin/sh" ` + ed25519Key(t)
	cases["second-key"] = ed25519Key(t) + "\n" + ed25519Key(t)

	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			msg := wantRefused(t, s.call(signReq(key, "k", []string{"a"}, "1h", nil, nil, nil)))
			// PROTOCOL.md promises the decision and class, not x/crypto's text.
			if !strings.HasPrefix(msg, "failed to parse public key: ") &&
				!strings.HasPrefix(msg, "rejected public key: ") &&
				!strings.HasPrefix(msg, "public key must not carry ") {
				t.Errorf("error = %q, want a public-key rejection", msg)
			}
		})
	}
}

// Only the size and exponent checks are under test, so the moduli are not
// products of primes.
func TestRSAModulusAndExponentBoundaries(t *testing.T) {
	s, caPub := provisionDev(t, certNow)
	line := func(bits uint, e int64) string {
		n := new(big.Int).Lsh(big.NewInt(1), bits-1)
		var fill [64]byte
		if _, err := rand.Read(fill[:]); err != nil {
			t.Fatal(err)
		}
		n.Or(n, new(big.Int).SetBytes(fill[:]))
		n.SetBit(n, 0, 1)
		return blobKey(ssh.KeyAlgoRSA, struct{ E, N *big.Int }{big.NewInt(e), n})
	}

	for name, key := range map[string]string{
		"2048-bit": line(2048, 65537),
		"2049-bit": line(2049, 65537),
		"8192-bit": line(8192, 65537),
		"e=3":      line(2048, 3),
		"e=2^24-1": line(2048, 1<<24-1),
	} {
		t.Run("signed/"+name, func(t *testing.T) {
			cert := certFor(t, s, caPub, signReq(key, "k", []string{"a"}, "1h", nil, nil, nil))
			want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cert.Key.Marshal(), want.Marshal()) {
				t.Error("certified key differs from the requested key")
			}
		})
	}

	for name, tc := range map[string]struct{ key, want string }{
		"2047-bit": {line(2047, 65537), "rejected public key: RSA key too small: 2047 bits (minimum 2048)"},
		"8193-bit": {line(8193, 65537), "rejected public key: RSA key too large: 8193 bits (maximum 8192)"},
		"e=1":      {line(2048, 1), "rejected public key: RSA public exponent must be an odd integer >= 3"},
		"e=65536":  {line(2048, 65536), "rejected public key: RSA public exponent must be an odd integer >= 3"},
		"e=-3":     {line(2048, -3), "rejected public key: malformed RSA public exponent"},
	} {
		t.Run("refused/"+name, func(t *testing.T) {
			got := wantRefused(t, s.call(signReq(tc.key, "k", []string{"a"}, "1h", nil, nil, nil)))
			if got != tc.want {
				t.Errorf("error = %q, want %q", got, tc.want)
			}
		})
	}
}

// sameRequestedContent compares every field the request or the device decides;
// serial, nonce and signature are random per certificate.
func sameRequestedContent(t *testing.T, got, want *ssh.Certificate) {
	t.Helper()
	if got.CertType != want.CertType || got.KeyId != want.KeyId ||
		got.ValidAfter != want.ValidAfter || got.ValidBefore != want.ValidBefore {
		t.Errorf("type/id/window = %d %q %d..%d, want %d %q %d..%d",
			got.CertType, got.KeyId, got.ValidAfter, got.ValidBefore,
			want.CertType, want.KeyId, want.ValidAfter, want.ValidBefore)
	}
	if !slices.Equal(got.ValidPrincipals, want.ValidPrincipals) {
		t.Errorf("principals = %q, want %q", got.ValidPrincipals, want.ValidPrincipals)
	}
	if !maps.Equal(got.CriticalOptions, want.CriticalOptions) {
		t.Errorf("critical options = %q, want %q", got.CriticalOptions, want.CriticalOptions)
	}
	if !maps.Equal(got.Extensions, want.Extensions) {
		t.Errorf("extensions = %q, want %q", got.Extensions, want.Extensions)
	}
	if !bytes.Equal(got.Key.Marshal(), want.Key.Marshal()) {
		t.Error("certified key changed")
	}
	if !bytes.Equal(got.SignatureKey.Marshal(), want.SignatureKey.Marshal()) {
		t.Error("signature key changed")
	}
	if len(got.Reserved) != 0 {
		t.Errorf("reserved = %x, want empty", got.Reserved)
	}
}

// A signing request has no way to choose the certificate type, serial, window,
// nonce, CA or extra fields: a key the request does not have is refused,
// inside the body and beside it.
func TestExtraRequestKeysAreRefused(t *testing.T) {
	s, caPub := provisionDev(t, certNow)
	key, other := ed25519Key(t), ecdsaKey(t, elliptic.P384())
	base := signReq(key, "k", []string{"alice"}, "1h",
		map[string]string{"permit-pty": ""}, nil, map[string]string{"force-command": "/bin/true"})
	want := certFor(t, s, caPub, base)

	extra := map[string]string{
		"cert_type": "2", "type": `"host"`, "CertType": "2", "serial": "1",
		"valid_after": "0", "valid_before": "18446744073709551615",
		"ValidBefore": "4000000000", "nonce": `"AAAA"`,
		"signature_key": `"` + other + `"`, "ca_key": `"` + other + `"`,
		"reserved": `"x"`, "valid_principals": `["root"]`, "public_key": `"` + other + `"`,
		"extensions": `{"permit-X11-forwarding":""}`, "options": `{"source-address":"0.0.0.0/0"}`,
		"hsm": `{"factoryReset":{"confirm":"ERASE"}}`,
	}
	insideSign := func(members string) string {
		return strings.Replace(base, `{"signSshKey":{`, `{"signSshKey":{`+members+`,`, 1)
	}
	var all []string
	lines := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(extra)) {
		member := `"` + name + `":` + extra[name]
		all = append(all, member)
		lines["inside/"+name] = insideSign(member)
		if name != "hsm" { // a top-level hsm is a second variant, covered with the framing tests
			lines["top-level/"+name] = "{" + member + "," + base[1:]
		}
	}
	lines["inside/all-at-once"] = insideSign(strings.Join(all, ","))

	for name, line := range lines {
		t.Run(name, func(t *testing.T) {
			if msg := wantRefused(t, s.call(line)); !strings.HasPrefix(msg, "invalid request: unknown field ") {
				t.Errorf("error = %q, want the unknown field named", msg)
			}
		})
	}

	// None of it reached the management path or replaced the CA.
	st := hsmBody(t, s.call(`{"hsm":{"status":{}}}`), "status")
	if st["state"] != "devReady" || st["keyPresent"] != true {
		t.Errorf("device state changed: %v", st)
	}
	sameRequestedContent(t, certFor(t, s, caPub, base), want)
}

// A repeated field would let an inspector and the device read different values.
func TestRepeatedSigningFieldsAreRefused(t *testing.T) {
	s, _ := provisionDev(t, certNow)
	base := signReq(ed25519Key(t), "k", []string{"alice"}, "1h",
		map[string]string{"permit-pty": ""}, map[string]string{"a@b": ""}, map[string]string{"force-command": "x"})
	for name, value := range map[string]string{
		"ssh_key": `"x"`, "key_id": `"other"`, "principals": `["root"]`, "validity": `"24h"`,
		"permissions": "{}", "custom_attributes": "{}", "critical_options": "{}",
	} {
		t.Run(name, func(t *testing.T) {
			line := strings.Replace(base, `{"signSshKey":{`, `{"signSshKey":{"`+name+`":`+value+`,`, 1)
			if msg := wantRefused(t, s.call(line)); !strings.HasPrefix(msg, "json.Unmarshal failed: ") {
				t.Errorf("error = %q, want a parse rejection", msg)
			}
		})
	}
}
