// Package hsmproto mirrors the additive `hsm` management envelope that the
// PicoSignet device speaks on top of the cerberus signer protocol. The signer-path
// types (signSshKey, ping, etc.) come from github.com/pkilar/cerberus/messages;
// these types cover device provisioning and lifecycle.
package hsmproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/pkilar/cerberus/messages"
)

// Envelope is the top-level request as the device sees it: a management `hsm`
// field rides alongside the cerberus request variants. Only the relevant field
// is set per request.
type Envelope struct {
	Hsm *Request `json:"hsm,omitempty"`
}

// Request carries exactly one management command.
type Request struct {
	Init             *InitReq          `json:"init,omitempty"`
	GenerateKey      *GenerateKey      `json:"generateKey,omitempty"`
	GetPublicKey     *Empty            `json:"getPublicKey,omitempty"`
	Unlock           *PinReq           `json:"unlock,omitempty"`
	Lock             *Empty            `json:"lock,omitempty"`
	SetTime          *SetTimeReq       `json:"setTime,omitempty"`
	Status           *Empty            `json:"status,omitempty"`
	ChangePin        *ChangePinReq     `json:"changePin,omitempty"`
	AddEntropy       *AddEntropy       `json:"addEntropy,omitempty"`
	SelfTest         *Empty            `json:"selfTest,omitempty"`
	FactoryReset     *FactoryResetReq  `json:"factoryReset,omitempty"`
	RebootBootloader *RebootBootloader `json:"rebootBootloader,omitempty"`
}

// Empty is a command with no arguments.
type Empty struct{}

type InitReq struct {
	Mode          string `json:"mode"`
	Pin           string `json:"pin,omitempty"`
	MaxRetries    *uint8 `json:"maxRetries,omitempty"`
	WipeOnLockout *bool  `json:"wipeOnLockout,omitempty"`
}

type GenerateKey struct {
	Force bool `json:"force,omitempty"`
	// Pin is required to replace an existing key on an unlocked prod device.
	Pin string `json:"pin,omitempty"`
}

type PinReq struct {
	Pin string `json:"pin"`
}

type SetTimeReq struct {
	UnixSeconds int64 `json:"unixSeconds"`
}

type ChangePinReq struct {
	CurrentPin string `json:"currentPin"`
	NewPin     string `json:"newPin"`
}

type AddEntropy struct {
	Hex string `json:"hex"`
}

// FactoryResetReq erases the CA key and all config. A production device
// requires Pin unless firmware latched the physical recovery strap at boot.
// A lockedOut device accepts only that physical recovery path.
type FactoryResetReq struct {
	Confirm string `json:"confirm"`
	Pin     string `json:"pin,omitempty"`
}

// RebootBootloader resets the device into the USB bootloader for reflashing.
// Gated the same way as FactoryResetReq: free before the device is ever
// initialized or in dev mode, otherwise Pin is required unless firmware
// latched physical recovery at boot.
type RebootBootloader struct {
	Pin string `json:"pin,omitempty"`
}

// Response is the device's reply envelope. Only the matching field is set; on
// failure, Error is populated.
type Response struct {
	Hsm *ResponseBody `json:"hsm,omitempty"`
	// Error carries a top-level signer-path error (e.g. when a management line
	// is rejected by the bridge or the device returns a signer error).
	Error *string `json:"error,omitempty"`
}

// ResponseBody holds the per-command response payloads.
type ResponseBody struct {
	Error            *Error         `json:"error,omitempty"`
	Init             *InitResp      `json:"init,omitempty"`
	GenerateKey      *PublicKeyResp `json:"generateKey,omitempty"`
	GetPublicKey     *PublicKeyResp `json:"getPublicKey,omitempty"`
	Unlock           *OkResp        `json:"unlock,omitempty"`
	Lock             *OkResp        `json:"lock,omitempty"`
	SetTime          *SetTimeResp   `json:"setTime,omitempty"`
	Status           *Status        `json:"status,omitempty"`
	ChangePin        *OkResp        `json:"changePin,omitempty"`
	AddEntropy       *OkResp        `json:"addEntropy,omitempty"`
	SelfTest         *SelfTestResp  `json:"selfTest,omitempty"`
	FactoryReset     *OkResp        `json:"factoryReset,omitempty"`
	RebootBootloader *OkResp        `json:"rebootBootloader,omitempty"`
}

type Error struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	RemainingAttempts *int   `json:"remainingAttempts,omitempty"`
	BackoffMs         *int   `json:"backoffMs,omitempty"`
}

type InitResp struct {
	Ok   bool   `json:"ok"`
	Mode string `json:"mode"`
}

type PublicKeyResp struct {
	Ok        bool   `json:"ok,omitempty"`
	PublicKey string `json:"publicKey"`
}

type OkResp struct {
	Ok bool `json:"ok"`
}

type SetTimeResp struct {
	Ok          bool   `json:"ok"`
	UptimeMs    uint64 `json:"uptimeMs"`
	PreviousSet bool   `json:"previousSet"`
}

type Status struct {
	State          string `json:"state"`
	Mode           string `json:"mode"`
	KeyPresent     bool   `json:"keyPresent"`
	KeyType        string `json:"keyType,omitempty"`
	Unlocked       bool   `json:"unlocked"`
	ClockSet       bool   `json:"clockSet"`
	UnixSeconds    *int64 `json:"unixSeconds,omitempty"`
	UptimeMs       uint64 `json:"uptimeMs"`
	RetryRemaining *int   `json:"retryRemaining,omitempty"`
	FwVersion      string `json:"fwVersion"`
	Serial         string `json:"serial"`
	HeapFreeBytes  uint64 `json:"heapFreeBytes"`
	OtpSecret      bool   `json:"otpSecret"`
	GlitchArmed    bool   `json:"glitchArmed"`
	SecureBoot     bool   `json:"secureBoot"`
	GlitchReset    bool   `json:"glitchReset"`
	// PhysicalRecovery is set when the device booted with the recovery strap
	// (GPIO15) low, which waives the PIN for reset and reflashing.
	PhysicalRecovery bool `json:"physicalRecovery"`
	// LegacyRecords is set while the device serves a flash record written by
	// firmware that did not authenticate its records. The first successful
	// unlock rewrites them.
	LegacyRecords bool `json:"legacyRecords"`
}

type SelfTestResp struct {
	Ok    bool            `json:"ok"`
	Tests SelfTestDetails `json:"tests"`
}

type SelfTestDetails struct {
	P384Kat    string `json:"p384Kat"`
	Sha2Kat    string `json:"sha2Kat"`
	AeadKat    string `json:"aeadKat"`
	DrbgHealth string `json:"drbgHealth"`
	FlashCrc   string `json:"flashCrc"`
	OtpSecret  string `json:"otpSecret"`
}

// Marshal serializes a management request as a single JSON line.
func (r *Request) Marshal() ([]byte, error) {
	return json.Marshal(Envelope{Hsm: r})
}

// signerBodies maps each cerberus signer-path variant (the fields of
// messages.Request) to the type of its body.
var signerBodies = map[string]reflect.Type{
	"loadKeySigner":     reflect.TypeFor[messages.LoadKeySignerRequest](),
	"signSshKey":        reflect.TypeFor[messages.EnclaveSigningRequest](),
	"ping":              reflect.TypeFor[messages.PingRequest](),
	"getEnclaveMetrics": reflect.TypeFor[messages.GetEnclaveMetricsRequest](),
}

// ErrManagementLine reports a request line with a top-level key that is, or
// could be read as, the `hsm` management variant.
var ErrManagementLine = errors.New("request has an hsm key")

// SignerLine checks a request line from a client that may not send management
// commands. It returns the line to send to the device in place of the client's
// bytes.
//
// The device parses requests with serde, which disagrees with encoding/json on
// some input. serde fills a struct from a JSON array by field position, and it
// matches keys exactly where encoding/json ignores case and lets the last of
// two equal keys win. So asking encoding/json what a line says does not say
// what the device will run. SignerLine accepts one JSON object naming exactly
// one signer variant, whose body is an object, with every key at every level
// spelled exactly as the field it sets and given once. A key it does not know
// is refused, never dropped: a misspelt critical_options would otherwise yield
// a certificate without the restriction. A key equal to "hsm" in any letter
// case is reported as ErrManagementLine, whatever else is wrong with the line.
func SignerLine(line []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, parseError(err)
	}
	if tok != json.Delim('{') {
		return nil, errors.New("request must be a JSON object")
	}
	var variant string
	var body json.RawMessage
	// Values of refused keys all decode into one reused buffer, so a line
	// padded with them costs no more than its length. The first fault is held
	// back until every key has been checked for "hsm".
	var skipped json.RawMessage
	var fault error
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, parseError(err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("request must be a JSON object")
		}
		if strings.EqualFold(key, "hsm") {
			return nil, ErrManagementLine
		}
		dst := &skipped
		var keyFault error
		switch {
		case signerBodies[key] == nil:
			keyFault = fmt.Errorf("unknown field %.64q", key)
		case variant == "":
			variant, dst = key, &body
		case variant == key:
			keyFault = fmt.Errorf("duplicate key %q", key)
		default:
			keyFault = errors.New("request names more than one operation")
		}
		if fault == nil {
			fault = keyFault
		}
		if err := dec.Decode(dst); err != nil {
			return nil, parseError(err)
		}
	}
	if tok, err := dec.Token(); err != nil {
		return nil, parseError(err)
	} else if tok != json.Delim('}') {
		return nil, errors.New("request must be a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the request object")
	}
	switch {
	case fault != nil:
		return nil, fault
	case variant == "":
		return nil, errors.New("request names no operation")
	case body[0] != '{':
		return nil, fmt.Errorf("%s must be a JSON object", variant)
	}
	fields := json.NewDecoder(bytes.NewReader(body))
	// Numbers are the device's business, however large.
	fields.UseNumber()
	if err := checkFields(fields, signerBodies[variant]); err != nil {
		return nil, fmt.Errorf("%s: %w", variant, err)
	}

	// variant is a key of signerBodies. It is marshaled all the same, so that
	// the line is one object whatever that table comes to hold.
	name, err := json.Marshal(variant)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteByte('{')
	out.Write(name)
	out.WriteByte(':')
	// Compact drops whitespace without escaping HTML, so string values reach
	// the device byte for byte.
	if err := json.Compact(&out, body); err != nil {
		return nil, parseError(err)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// checkFields reads from dec one value for a field of type t. It refuses a key
// that t does not declare under that exact spelling, a key given twice, and an
// object or array where t has none. A scalar of the wrong type is left for the
// device to reject.
func checkFields(dec *json.Decoder, t reflect.Type) error {
	tok, err := dec.Token()
	if err != nil {
		return parseError(err)
	}
	switch tok {
	case json.Delim('{'):
		if t.Kind() != reflect.Struct && t.Kind() != reflect.Map {
			return errors.New("unexpected object")
		}
		seen := make(map[string]bool)
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return parseError(err)
			}
			key, ok := tok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate key %.64q", key)
			}
			seen[key] = true
			var value reflect.Type
			if t.Kind() == reflect.Map {
				value = t.Elem()
			} else if value = jsonField(t, key); value == nil {
				return fmt.Errorf("unknown field %.64q", key)
			}
			if err := checkFields(dec, value); err != nil {
				return err
			}
		}
	case json.Delim('['):
		if t.Kind() != reflect.Slice {
			return errors.New("unexpected array")
		}
		for dec.More() {
			if err := checkFields(dec, t.Elem()); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return parseError(err)
	}
	return nil
}

// jsonField returns the type of the field of struct t whose JSON name is
// exactly name, or nil.
func jsonField(t reflect.Type, name string) reflect.Type {
	for i := range t.NumField() {
		f := t.Field(i)
		if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag == name && f.IsExported() {
			return f.Type
		}
	}
	return nil
}

// parseError reports a truncated line the way json.Unmarshal does.
func parseError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("unexpected end of JSON input")
	}
	return err
}

// IsManagementLine reports whether a listener that does not allow management
// must refuse line. It fails closed: any line SignerLine rejects counts,
// including one that is not valid JSON.
func IsManagementLine(line []byte) bool {
	_, err := SignerLine(line)
	return err != nil
}
