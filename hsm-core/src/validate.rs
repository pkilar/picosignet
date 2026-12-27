//! Signing-request validation, reproducing cerberus `ssh-cert-signer`'s rules
//! and — where practical — its exact top-level error strings.
//!
//! The check order matches `SignPublicKey`/`validateSigningRequest`:
//! field-presence → `ParseDuration` → principals → permissions∩custom_attrs →
//! key parse → key algorithm/size → duration sign → duration max. The
//! `invalid request: `, `failed to parse public key: `, and `rejected public
//! key: ` prefixes mirror the Go wrapping so a rejection reads identically.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};

use crate::goduration::{format_duration, parse_duration};
use crate::proto::EnclaveSigningRequest;
use crate::sshwire::{parse_authorized_key, KeyError, KeyKind, ParsedKey};

/// Maximum principals per request (cerberus `messages.MaxPrincipals`).
pub const MAX_PRINCIPALS: usize = 100;
/// Longest principal, in bytes.
pub const MAX_PRINCIPAL_LEN: usize = 256;
/// Longest key ID, in bytes.
pub const MAX_KEY_ID_LEN: usize = 256;
/// Longest `validity` string, in bytes.
pub const MAX_VALIDITY_LEN: usize = 64;
/// Most entries in each of `permissions`, `custom_attributes` and
/// `critical_options`.
pub const MAX_MAP_ENTRIES: usize = 64;
/// Longest extension or critical-option name, in bytes.
pub const MAX_NAME_LEN: usize = 128;
/// Longest extension or critical-option value, in bytes.
pub const MAX_VALUE_LEN: usize = 4096;
/// Maximum certificate validity in nanoseconds (cerberus `messages.MaxValidity`
/// = 24h).
pub const MAX_VALIDITY_NS: i64 = 24 * 3600 * 1_000_000_000;
const MIN_RSA_BITS: u32 = 2048;
const MAX_RSA_BITS: u32 = 8192;

/// The validated, ready-to-sign request data.
pub struct Validated {
    pub key: ParsedKey,
    pub duration_ns: i64,
    /// `permissions ∪ custom_attributes`, sorted (becomes cert Extensions).
    pub extensions: BTreeMap<String, String>,
    /// Cert critical options, sorted.
    pub critical_options: BTreeMap<String, String>,
}

/// Validate `req`, returning the validated data or the exact top-level error
/// message string to place in `{"error": ...}`.
///
/// The length and control-character limits go beyond cerberus: these strings
/// end up in a CA-signed certificate, in log lines and in authorization
/// decisions. Their messages name the field and the limit, never the value.
pub fn validate(req: &EnclaveSigningRequest) -> Result<Validated, String> {
    // 1. Field presence, duration parse, principals, map-collision.
    let duration_ns = validate_request(req)?;

    // 2. Parse the public key.
    let key = parse_authorized_key(&req.ssh_key).map_err(map_key_error)?;

    // 3. Algorithm / size policy.
    validate_public_key(&key.kind)?;

    // 4. Duration sign and bound (post key checks, matching Go's order).
    if duration_ns <= 0 {
        return Err(format!(
            "validity duration must be positive (got {})",
            format_duration(duration_ns)
        ));
    }
    if duration_ns > MAX_VALIDITY_NS {
        return Err(format!(
            "validity duration {} exceeds maximum allowed {}",
            format_duration(duration_ns),
            format_duration(MAX_VALIDITY_NS)
        ));
    }

    // 5. Merge extensions (collision already rejected) and copy critical options.
    let mut extensions = BTreeMap::new();
    for (k, v) in &req.permissions {
        extensions.insert(k.clone(), v.clone());
    }
    for (k, v) in &req.custom_attributes {
        extensions.insert(k.clone(), v.clone());
    }
    let critical_options = req.critical_options.clone();

    Ok(Validated {
        key,
        duration_ns,
        extensions,
        critical_options,
    })
}

fn map_key_error(e: KeyError) -> String {
    match e {
        // Go emits the underlying x/crypto parse error here; we can't reproduce
        // its exact text, but the class (a parse rejection) matches.
        KeyError::Parse => "failed to parse public key: invalid authorized key".to_string(),
        KeyError::Options => "public key must not carry SSH options".to_string(),
        KeyError::Trailing => "public key must not carry trailing data".to_string(),
        KeyError::Rejected(r) => format!("rejected public key: {r}"),
    }
}

fn validate_request(req: &EnclaveSigningRequest) -> Result<i64, String> {
    if req.ssh_key.trim().is_empty() {
        return Err("invalid request: SSH key cannot be empty".to_string());
    }
    if req.key_id.trim().is_empty() {
        return Err("invalid request: KeyID cannot be empty".to_string());
    }
    if req.key_id.len() > MAX_KEY_ID_LEN {
        return Err(format!(
            "invalid request: KeyID exceeds {MAX_KEY_ID_LEN} bytes"
        ));
    }
    if has_control(&req.key_id) {
        return Err("invalid request: KeyID contains a control character".to_string());
    }
    if req.validity.trim().is_empty() {
        return Err("invalid request: validity duration cannot be empty".to_string());
    }
    // Before the parser, whose errors repeat the string.
    if req.validity.len() > MAX_VALIDITY_LEN {
        return Err(format!(
            "invalid request: validity duration exceeds {MAX_VALIDITY_LEN} bytes"
        ));
    }
    let duration = parse_duration(&req.validity)
        .map_err(|e| format!("invalid request: invalid validity duration format: {e}"))?;

    if req.principals.is_empty() {
        return Err("invalid request: principals cannot be empty".to_string());
    }
    if req.principals.total() > MAX_PRINCIPALS {
        return Err(format!(
            "invalid request: too many principals: {} (maximum: {})",
            req.principals.total(),
            MAX_PRINCIPALS
        ));
    }
    for (i, p) in req.principals.iter().enumerate() {
        if p.trim().is_empty() {
            return Err(format!(
                "invalid request: principal at index {i} cannot be empty"
            ));
        }
        if p.len() > MAX_PRINCIPAL_LEN {
            return Err(format!(
                "invalid request: principal at index {i} exceeds {MAX_PRINCIPAL_LEN} bytes"
            ));
        }
        if has_control(p) {
            return Err(format!(
                "invalid request: principal at index {i} contains a control character"
            ));
        }
    }
    // Before the collision check, which quotes a name.
    validate_map("permissions", &req.permissions)?;
    validate_map("custom_attributes", &req.custom_attributes)?;
    validate_map("critical_options", &req.critical_options)?;
    for k in req.custom_attributes.keys() {
        if req.permissions.contains_key(k) {
            return Err(format!(
                "invalid request: key {} present in both permissions and custom_attributes",
                crate::goduration::quote(k)
            ));
        }
    }
    Ok(duration)
}

/// A character that has no place in an identity or a name: a C0 or C1 control
/// character or DEL, a Unicode line or paragraph separator, or a bidirectional
/// embedding, override or isolate control. The first can drive a terminal that
/// prints a certificate or a log line; the last reorder what its reader sees.
fn has_control(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

/// Bound one of the three name/value maps. Values may hold line breaks and
/// tabs (a `force-command` can), but not NUL, which would truncate the string
/// for a C consumer.
fn validate_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_MAP_ENTRIES {
        return Err(format!(
            "invalid request: too many {field} entries (maximum: {MAX_MAP_ENTRIES})"
        ));
    }
    for (name, value) in map {
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(format!(
                "invalid request: {field} name must be 1 to {MAX_NAME_LEN} bytes"
            ));
        }
        if has_control(name) {
            return Err(format!(
                "invalid request: {field} name contains a control character"
            ));
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(format!(
                "invalid request: {field} value exceeds {MAX_VALUE_LEN} bytes"
            ));
        }
        if value.contains('\0') {
            return Err(format!("invalid request: {field} value contains NUL"));
        }
    }
    Ok(())
}

fn validate_public_key(kind: &KeyKind) -> Result<(), String> {
    match kind {
        KeyKind::Rsa { bits } => {
            if *bits < MIN_RSA_BITS {
                return Err(format!(
                    "rejected public key: RSA key too small: {bits} bits (minimum {MIN_RSA_BITS})"
                ));
            }
            if *bits > MAX_RSA_BITS {
                // cerberus rejects this at parse time ("ssh: rsa modulus too
                // large"); we reject here. Same accept/reject decision.
                return Err(format!(
                    "rejected public key: RSA key too large: {bits} bits (maximum {MAX_RSA_BITS})"
                ));
            }
        }
        KeyKind::EcdsaP256 | KeyKind::EcdsaP384 | KeyKind::EcdsaP521 | KeyKind::Ed25519 => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::sshwire::{b64_encode, put_string};

    fn ed25519_line() -> String {
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-ed25519");
        put_string(&mut blob, &[0u8; 32]);
        format!("ssh-ed25519 {}", b64_encode(&blob))
    }

    fn rsa_line(bits: u32) -> String {
        // Build an ssh-rsa blob with a modulus of the requested bit length.
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-rsa");
        put_string(&mut blob, &[1, 0, 1]); // e = 65537
        let nbytes = (bits as usize).div_ceil(8);
        let mut n = vec![0u8; nbytes];
        n[0] = 0x80; // set top bit so bit length is exactly `bits`
                     // mpint with high bit set needs a 0x00 pad to stay positive.
        let mut mpint = vec![0x00];
        mpint.extend_from_slice(&n);
        put_string(&mut blob, &mpint);
        format!("ssh-rsa {}", b64_encode(&blob))
    }

    fn base_req() -> EnclaveSigningRequest {
        EnclaveSigningRequest {
            ssh_key: ed25519_line(),
            key_id: "kid".to_string(),
            principals: vec!["alice".to_string()].into(),
            validity: "1h".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn accepts_valid_request() {
        let v = validate(&base_req()).unwrap();
        assert_eq!(v.duration_ns, 3_600_000_000_000);
    }

    #[test]
    fn error_messages_match_cerberus() {
        let cases: Vec<(EnclaveSigningRequest, &str)> = vec![
            (
                EnclaveSigningRequest {
                    ssh_key: "  ".to_string(),
                    ..base_req()
                },
                "invalid request: SSH key cannot be empty",
            ),
            (
                EnclaveSigningRequest {
                    key_id: "".to_string(),
                    ..base_req()
                },
                "invalid request: KeyID cannot be empty",
            ),
            (
                EnclaveSigningRequest {
                    validity: "".to_string(),
                    ..base_req()
                },
                "invalid request: validity duration cannot be empty",
            ),
            (
                EnclaveSigningRequest {
                    validity: "5x".to_string(),
                    ..base_req()
                },
                "invalid request: invalid validity duration format: time: unknown unit \"x\" in duration \"5x\"",
            ),
            (
                EnclaveSigningRequest {
                    principals: vec![].into(),
                    ..base_req()
                },
                "invalid request: principals cannot be empty",
            ),
            (
                EnclaveSigningRequest {
                    principals: vec!["a".to_string(), "  ".to_string()].into(),
                    ..base_req()
                },
                "invalid request: principal at index 1 cannot be empty",
            ),
            (
                EnclaveSigningRequest {
                    validity: "25h".to_string(),
                    ..base_req()
                },
                "validity duration 25h0m0s exceeds maximum allowed 24h0m0s",
            ),
        ];
        for (req, want) in cases {
            assert_eq!(validate(&req).err().as_deref(), Some(want));
        }
    }

    #[test]
    fn too_many_principals() {
        let req = EnclaveSigningRequest {
            principals: (0..101).map(|i| format!("p{i}")).collect(),
            ..base_req()
        };
        assert_eq!(
            validate(&req).err().as_deref(),
            Some("invalid request: too many principals: 101 (maximum: 100)")
        );
    }

    #[test]
    fn permissions_custom_collision() {
        let mut req = base_req();
        req.permissions
            .insert("permit-pty".to_string(), String::new());
        req.custom_attributes
            .insert("permit-pty".to_string(), "x".to_string());
        assert_eq!(
            validate(&req).err().as_deref(),
            Some("invalid request: key \"permit-pty\" present in both permissions and custom_attributes")
        );
    }

    #[test]
    fn rsa_size_policy() {
        let small = EnclaveSigningRequest {
            ssh_key: rsa_line(1024),
            ..base_req()
        };
        assert_eq!(
            validate(&small).err().as_deref(),
            Some("rejected public key: RSA key too small: 1024 bits (minimum 2048)")
        );

        let ok = EnclaveSigningRequest {
            ssh_key: rsa_line(2048),
            ..base_req()
        };
        assert!(validate(&ok).is_ok());

        let big = EnclaveSigningRequest {
            ssh_key: rsa_line(16384),
            ..base_req()
        };
        assert!(validate(&big)
            .err()
            .unwrap()
            .starts_with("rejected public key: RSA key too large"));
    }

    #[test]
    fn options_and_trailing_rejected() {
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-ed25519");
        put_string(&mut blob, &[0u8; 32]);
        let b = b64_encode(&blob);

        let opt = EnclaveSigningRequest {
            ssh_key: format!("no-pty ssh-ed25519 {b}"),
            ..base_req()
        };
        assert_eq!(
            validate(&opt).err().as_deref(),
            Some("public key must not carry SSH options")
        );

        let trail = EnclaveSigningRequest {
            ssh_key: format!("ssh-ed25519 {b}\nssh-ed25519 {b}"),
            ..base_req()
        };
        assert_eq!(
            validate(&trail).err().as_deref(),
            Some("public key must not carry trailing data")
        );
    }

    // Breaks if the 24 h comparison becomes >= or is taken in whole seconds, or
    // zero and negative durations get through.
    #[test]
    fn validity_is_accepted_from_one_nanosecond_to_exactly_24h() {
        for (validity, ok) in [
            ("1ns", true),
            ("24h", true),
            ("23h59m59.999999999s", true),
            ("86400s", true),
            ("24h0m0.000000001s", false),
            ("86400000000001ns", false),
            ("0", false),
            ("0s", false),
            ("-1ns", false),
            ("-24h", false),
        ] {
            let req = EnclaveSigningRequest {
                validity: validity.to_string(),
                ..base_req()
            };
            assert_eq!(validate(&req).is_ok(), ok, "{validity}");
        }
    }

    // Breaks if the principal limit becomes exclusive.
    #[test]
    fn exactly_the_maximum_number_of_principals_is_accepted() {
        let req = EnclaveSigningRequest {
            principals: (0..MAX_PRINCIPALS).map(|i| format!("p{i}")).collect(),
            ..base_req()
        };
        assert!(validate(&req).is_ok());
    }

    fn refusal(edit: impl FnOnce(&mut EnclaveSigningRequest)) -> Option<String> {
        let mut req = base_req();
        edit(&mut req);
        validate(&req).err()
    }

    #[test]
    fn control_characters_and_oversized_fields_are_refused() {
        let long = "a".repeat(8192);
        for bad in ["root\0", "a\nroot", "\u{1b}[2J", "a\u{7f}", long.as_str()] {
            let mut principal = base_req();
            principal.principals = vec![bad.to_string()].into();
            let mut key_id = base_req();
            key_id.key_id = bad.to_string();
            let mut option = base_req();
            option
                .critical_options
                .insert(bad.to_string(), String::new());
            let mut extension = base_req();
            extension.permissions.insert(bad.to_string(), String::new());
            let mut attribute = base_req();
            attribute
                .custom_attributes
                .insert(bad.to_string(), String::new());
            for (field, req) in [
                ("principal", principal),
                ("key_id", key_id),
                ("critical option name", option),
                ("extension name", extension),
                ("custom attribute name", attribute),
            ] {
                let err = validate(&req).err().expect(field);
                assert!(
                    err.len() < 100 && !err.contains("root") && !err.contains("aaaa"),
                    "{field}: {err}"
                );
            }
        }
    }

    // C1 controls drive 8-bit terminals; the separators and the bidirectional
    // controls change what the reader of a log line or certificate dump sees.
    #[test]
    fn unicode_controls_and_bidi_overrides_are_refused_in_identities_and_names() {
        for c in [
            '\u{80}', '\u{9b}', '\u{9f}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}',
            '\u{2066}', '\u{2069}',
        ] {
            let s = format!("a{c}b");
            assert!(
                refusal(|r| r.principals = vec![s.clone()].into()).is_some(),
                "{c:?}"
            );
            assert!(refusal(|r| r.key_id = s.clone()).is_some(), "{c:?}");
            assert!(
                refusal(|r| {
                    r.permissions.insert(s.clone(), String::new());
                })
                .is_some(),
                "{c:?}"
            );
            assert!(
                refusal(|r| {
                    r.custom_attributes.insert(s.clone(), String::new());
                })
                .is_some(),
                "{c:?}"
            );
            assert!(
                refusal(|r| {
                    r.critical_options.insert(s.clone(), String::new());
                })
                .is_some(),
                "{c:?}"
            );
        }
        // Ordinary text in any script is untouched, joiners included, and a
        // value may hold anything but NUL.
        for ok in ["jos\u{e9}", "\u{65e5}\u{672c}", "a\u{200d}b", "a\u{a0}b"] {
            assert_eq!(
                refusal(|r| r.principals = vec![ok.to_string()].into()),
                None
            );
            assert_eq!(refusal(|r| r.key_id = ok.to_string()), None);
        }
        assert_eq!(
            refusal(|r| {
                r.critical_options
                    .insert("force-command".into(), "echo \u{202e}\u{9b}".into());
            }),
            None
        );
    }

    // Every byte below 0x20 and DEL, wherever a name or identity goes.
    #[test]
    fn every_ascii_control_character_is_refused() {
        for c in (0u8..0x20).chain([0x7f]).map(char::from) {
            let s = format!("a{c}b");
            assert!(refusal(|r| r.principals = vec![s.clone()].into()).is_some());
            assert!(refusal(|r| r.key_id = s.clone()).is_some());
            assert!(refusal(|r| {
                r.permissions.insert(s.clone(), String::new());
            })
            .is_some());
            assert!(refusal(|r| {
                r.critical_options.insert(s.clone(), String::new());
            })
            .is_some());
        }
    }

    #[test]
    fn each_limit_is_inclusive() {
        let text = |n: usize| "a".repeat(n);
        let principal = |n| refusal(|r| r.principals = vec![text(n)].into());
        assert_eq!(principal(MAX_PRINCIPAL_LEN), None);
        assert_eq!(
            principal(MAX_PRINCIPAL_LEN + 1).as_deref(),
            Some("invalid request: principal at index 0 exceeds 256 bytes")
        );
        // Bytes, not characters.
        assert!(refusal(|r| r.principals = vec!["\u{e9}".repeat(129)].into()).is_some());

        assert_eq!(refusal(|r| r.key_id = text(MAX_KEY_ID_LEN)), None);
        assert_eq!(
            refusal(|r| r.key_id = text(MAX_KEY_ID_LEN + 1)).as_deref(),
            Some("invalid request: KeyID exceeds 256 bytes")
        );

        // 64 bytes of a valid duration.
        let validity = format!("{}1h", "0".repeat(MAX_VALIDITY_LEN - 2));
        assert_eq!(refusal(|r| r.validity = validity.clone()), None);
        assert_eq!(
            refusal(|r| r.validity = format!("0{validity}")).as_deref(),
            Some("invalid request: validity duration exceeds 64 bytes")
        );

        type Pick = fn(&mut EnclaveSigningRequest) -> &mut BTreeMap<String, String>;
        let maps: [(&str, Pick); 3] = [
            ("permissions", |r| &mut r.permissions),
            ("custom_attributes", |r| &mut r.custom_attributes),
            ("critical_options", |r| &mut r.critical_options),
        ];
        for (field, map) in maps {
            let put = |name: String, value: String| {
                refusal(|r| {
                    map(r).insert(name, value);
                })
            };
            let entries = |n: usize| {
                refusal(|r| {
                    map(r).extend((0..n).map(|i| (format!("n{i}"), String::new())));
                })
            };
            assert_eq!(entries(MAX_MAP_ENTRIES), None, "{field}");
            assert_eq!(
                entries(MAX_MAP_ENTRIES + 1),
                Some(format!(
                    "invalid request: too many {field} entries (maximum: 64)"
                ))
            );
            assert_eq!(put(text(MAX_NAME_LEN), String::new()), None, "{field}");
            for name in [text(MAX_NAME_LEN + 1), String::new()] {
                assert_eq!(
                    put(name, String::new()),
                    Some(format!(
                        "invalid request: {field} name must be 1 to 128 bytes"
                    ))
                );
            }
            assert_eq!(put("n".into(), text(MAX_VALUE_LEN)), None, "{field}");
            assert_eq!(
                put("n".into(), text(MAX_VALUE_LEN + 1)),
                Some(format!("invalid request: {field} value exceeds 4096 bytes"))
            );
            assert_eq!(
                put("n".into(), "a\0".into()),
                Some(format!("invalid request: {field} value contains NUL"))
            );
            // Values may hold line breaks: a forced command can.
            assert_eq!(put("n".into(), "a\n\tb".into()), None, "{field}");
        }
    }

    // Ordinary non-ASCII and punctuation stay usable.
    #[test]
    fn printable_identities_are_accepted() {
        for ok in [
            "ren\u{e9}e",
            "a b",
            "user@example.com",
            "a\"],\"b",
            "-",
            "%q\\",
        ] {
            assert_eq!(
                refusal(|r| {
                    r.principals = vec![ok.to_string()].into();
                    r.key_id = ok.to_string();
                }),
                None,
                "{ok}"
            );
        }
    }
}
