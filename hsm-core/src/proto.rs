//! The JSON wire protocol.
//!
//! The signer-path types ([`Request`]'s `load_key_signer`/`sign_ssh_key`/
//! `ping`/`get_enclave_metrics` and their responses) mirror cerberus
//! `messages` field-for-field, including JSON key names and `omitempty`
//! semantics. An additive `hsm` variant carries device management. Unlike
//! Go's `encoding/json`, a key the envelope, the `hsm` object or a request or
//! command body does not have is refused, at every level: a misspelt or
//! misplaced restriction or option must not be dropped silently.
//!
//! serde quotes a wrong-typed string whole, escaped, in its error text. Every
//! field that does not take a string therefore goes through a visitor here
//! that cuts it first (see [`wrong_string`]); a new such field needs one too.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use serde::de::value::{MapAccessDeserializer, StringDeserializer};
use serde::de::{
    self, DeserializeSeed, Deserializer, Expected, IgnoredAny, IntoDeserializer, MapAccess,
    SeqAccess, Unexpected, Visitor,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::goduration::{quote, ECHO_MAX};
use crate::validate::{MAX_MAP_ENTRIES, MAX_PRINCIPALS};

/// Longest reply [`crate::dispatch::Hsm::process_line`] returns; a longer one is
/// replaced by a fixed error. The largest legitimate reply, a certificate
/// issued for a full 16 KiB request line, stays under 24 KiB.
pub const MAX_RESPONSE_LEN: usize = 32 * 1024;

/// serde's "invalid type" error for a string where something else was
/// expected, with a long string cut before serde formats it.
fn wrong_string<E: de::Error>(s: &str, expected: &dyn Expected) -> E {
    if s.len() <= ECHO_MAX {
        return E::invalid_type(Unexpected::Str(s), expected);
    }
    let mut end = ECHO_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let shown = format!("string {:?}...", &s[..end]);
    E::invalid_type(Unexpected::Other(&shown), expected)
}

/// Deserialize an optional request variant or command from a JSON object
/// (or `null`, meaning absent) and nothing else. serde's derived
/// `Deserialize` would also fill a struct from a JSON array by field
/// position, so `{"hsm":{"factoryReset":["ERASE"]}}` was a factory reset.
/// The protocol never sends arrays here, and a front end that inspects
/// requests by key would not look inside one.
fn object_only<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectOnly<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectOnly<T> {
        type Value = Option<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            // Not `deserialize_map`: serde_json would then report a string
            // itself, whole, without asking `visit_str`.
            d.deserialize_any(self)
        }

        fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
            Err(wrong_string(s, &self))
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map)).map(Some)
        }
    }

    d.deserialize_option(ObjectOnly(PhantomData))
}

/// A request or command body, and the first key it carried that its type does
/// not have (quoted and cut, ready for an error message). Dispatch refuses the
/// request when there is one, before acting on any of it.
#[derive(Debug, Default)]
pub struct Body<T> {
    pub args: T,
    pub unknown: Option<String>,
}

impl<T> Deref for Body<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.args
    }
}

/// [`object_only`] for a body, noting unknown keys. The known ones are the list
/// serde's derive hands to `deserialize_struct`, so there is no second list to
/// keep in step with the fields.
fn body<'de, D, T>(d: D) -> Result<Option<Body<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(object_only::<D, Noted<T>>(d)?.map(|n| n.0))
}

struct Noted<T>(Body<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Noted<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut unknown = None;
        let args = T::deserialize(NoteUnknown {
            inner: d,
            unknown: &mut unknown,
        })?;
        Ok(Noted(Body { args, unknown }))
    }
}

/// Passes a struct's map through to it, recording the first key it lacks.
struct NoteUnknown<'a, D> {
    inner: D,
    unknown: &'a mut Option<String>,
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for NoteUnknown<'_, D> {
    type Error = D::Error;

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_map(NoteKeys {
            visitor,
            fields,
            unknown: self.unknown,
        })
    }

    // Anything but a derived struct has no known keys: every key is unknown.
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.deserialize_struct("", &[], visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

struct NoteKeys<'a, V> {
    visitor: V,
    fields: &'static [&'static str],
    unknown: &'a mut Option<String>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for NoteKeys<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(f)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        self.visitor.visit_map(Keys {
            map,
            fields: self.fields,
            unknown: self.unknown,
        })
    }
}

struct Keys<'a, A> {
    map: A,
    fields: &'static [&'static str],
    unknown: &'a mut Option<String>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Keys<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        let Some(key) = self.map.next_key::<String>()? else {
            return Ok(None);
        };
        if self.unknown.is_none() && !self.fields.contains(&key.as_str()) {
            *self.unknown = Some(quote(&key));
        }
        let key: StringDeserializer<A::Error> = key.into_deserializer();
        seed.deserialize(key).map(Some)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        self.map.next_value_seed(seed)
    }
}

/// A field that takes a number or a boolean.
trait Scalar<'de>: Deserialize<'de> {
    /// serde's own name for the type in "expected ..." messages.
    const WHAT: &'static str;
}

impl Scalar<'_> for bool {
    const WHAT: &'static str = "a boolean";
}

impl Scalar<'_> for u8 {
    const WHAT: &'static str = "u8";
}

impl Scalar<'_> for i64 {
    const WHAT: &'static str = "i64";
}

/// Deserialize a [`Scalar`] as serde would, except that a long string is cut
/// before it is quoted back.
fn scalar<'de, D: Deserializer<'de>, T: Scalar<'de>>(d: D) -> Result<T, D::Error> {
    struct ScalarVisitor<T>(PhantomData<T>);

    impl<'de, T: Scalar<'de>> Visitor<'de> for ScalarVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(T::WHAT)
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<T, E> {
            T::deserialize(v.into_deserializer())
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<T, E> {
            T::deserialize(v.into_deserializer())
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<T, E> {
            T::deserialize(v.into_deserializer())
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<T, E> {
            T::deserialize(v.into_deserializer())
        }

        fn visit_str<E: de::Error>(self, s: &str) -> Result<T, E> {
            Err(wrong_string(s, &self))
        }
    }

    d.deserialize_any(ScalarVisitor(PhantomData))
}

/// [`scalar`] for an optional field: `null` means absent.
fn optional_scalar<'de, D: Deserializer<'de>, T: Scalar<'de>>(d: D) -> Result<Option<T>, D::Error> {
    struct OptionalVisitor<T>(PhantomData<T>);

    impl<'de, T: Scalar<'de>> Visitor<'de> for OptionalVisitor<T> {
        type Value = Option<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("option")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            scalar(d).map(Some)
        }
    }

    d.deserialize_option(OptionalVisitor(PhantomData))
}

/// A string that is type-checked and thrown away.
struct SkippedString;

impl<'de> Deserialize<'de> for SkippedString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Skip;

        impl Visitor<'_> for Skip {
            type Value = SkippedString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E>(self, _: &str) -> Result<SkippedString, E> {
                Ok(SkippedString)
            }
        }

        d.deserialize_str(Skip)
    }
}

/// The principals of a signing request. A request line has room for thousands
/// of entries, far more than the heap should hold, so only one past
/// [`MAX_PRINCIPALS`] is kept (enough to be refused) and the rest are counted.
#[derive(Debug, Default, Clone)]
pub struct Principals {
    kept: Vec<String>,
    dropped: usize,
}

impl Principals {
    /// How many entries the request carried.
    pub fn total(&self) -> usize {
        self.kept.len().saturating_add(self.dropped)
    }
}

impl Deref for Principals {
    type Target = Vec<String>;

    fn deref(&self) -> &Vec<String> {
        &self.kept
    }
}

impl DerefMut for Principals {
    fn deref_mut(&mut self) -> &mut Vec<String> {
        &mut self.kept
    }
}

impl From<Vec<String>> for Principals {
    fn from(kept: Vec<String>) -> Self {
        Principals { kept, dropped: 0 }
    }
}

impl FromIterator<String> for Principals {
    fn from_iter<I: IntoIterator<Item = String>>(entries: I) -> Self {
        Vec::from_iter(entries).into()
    }
}

impl<'de> Deserialize<'de> for Principals {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct List;

        impl<'de> Visitor<'de> for List {
            type Value = Principals;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence")
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<Principals, E> {
                Err(wrong_string(s, &self))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Principals, A::Error> {
                let mut list = Principals::default();
                while list.kept.len() <= MAX_PRINCIPALS {
                    match seq.next_element()? {
                        Some(p) => list.kept.push(p),
                        None => return Ok(list),
                    }
                }
                while seq.next_element::<SkippedString>()?.is_some() {
                    list.dropped = list.dropped.saturating_add(1);
                }
                Ok(list)
            }
        }

        d.deserialize_any(List)
    }
}

/// A string map of a signing request, holding at most one entry past
/// [`MAX_MAP_ENTRIES`] (enough to be refused). A repeated key takes the last
/// value, as in Go.
fn bounded_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    struct Map;

    impl<'de> Visitor<'de> for Map {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map")
        }

        fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
            Err(wrong_string(s, &self))
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while out.len() <= MAX_MAP_ENTRIES {
                match map.next_entry()? {
                    Some((k, v)) => {
                        out.insert(k, v);
                    }
                    None => return Ok(out),
                }
            }
            while map.next_entry::<SkippedString, SkippedString>()?.is_some() {}
            Ok(out)
        }
    }

    d.deserialize_any(Map)
}

// ===========================================================================
// Top-level request envelope
// ===========================================================================

/// One request. Exactly one variant must be set (enforced in dispatch).
#[derive(Debug, Default, Deserialize)]
pub struct Request {
    #[serde(rename = "loadKeySigner", default, deserialize_with = "body")]
    pub load_key_signer: Option<Body<LoadKeySignerRequest>>,
    #[serde(rename = "signSshKey", default, deserialize_with = "body")]
    pub sign_ssh_key: Option<Body<EnclaveSigningRequest>>,
    #[serde(default, deserialize_with = "body")]
    pub ping: Option<Body<PingRequest>>,
    #[serde(rename = "getEnclaveMetrics", default, deserialize_with = "body")]
    pub get_enclave_metrics: Option<Body<GetEnclaveMetricsRequest>>,
    #[serde(default, deserialize_with = "body")]
    pub hsm: Option<Body<HsmRequest>>,
}

/// Parse one request line. As in the bodies, the first key the envelope does
/// not have is noted, for dispatch to refuse.
pub fn parse_request(line: &[u8]) -> Result<Body<Request>, serde_json::Error> {
    serde_json::from_slice::<Noted<Request>>(line).map(|noted| noted.0)
}

/// AWS credentials in cerberus; ignored by the HSM and never stored.
#[derive(Debug, Default, Deserialize)]
pub struct LoadKeySignerRequest {
    #[serde(default)]
    pub credentials: Option<IgnoredAny>,
}

/// `ping` is an empty object.
#[derive(Debug, Default, Deserialize)]
pub struct PingRequest {}

/// `getEnclaveMetrics` is an empty object.
#[derive(Debug, Default, Deserialize)]
pub struct GetEnclaveMetricsRequest {}

/// The signing request — mirrors cerberus `EnclaveSigningRequest`. All fields
/// default so a missing field behaves like Go's zero value and is caught by
/// validation with the right message (rather than a JSON parse error).
#[derive(Debug, Default, Deserialize)]
pub struct EnclaveSigningRequest {
    #[serde(default)]
    pub ssh_key: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub principals: Principals,
    #[serde(default)]
    pub validity: String,
    #[serde(default, deserialize_with = "bounded_map")]
    pub permissions: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "bounded_map")]
    pub custom_attributes: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "bounded_map")]
    pub critical_options: BTreeMap<String, String>,
}

// ===========================================================================
// Top-level response envelope
// ===========================================================================

/// One response. Only the set variant is serialized (`omitempty` semantics),
/// matching cerberus.
#[derive(Debug, Default, Serialize)]
pub struct Response {
    #[serde(rename = "loadKeySigner", skip_serializing_if = "Option::is_none")]
    pub load_key_signer: Option<LoadKeySignerResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(rename = "signSshKey", skip_serializing_if = "Option::is_none")]
    pub sign_ssh_key: Option<SigningResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pong: Option<PingResponse>,
    #[serde(rename = "enclaveMetrics", skip_serializing_if = "Option::is_none")]
    pub enclave_metrics: Option<EnclaveMetricsResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsm: Option<HsmResponse>,
}

impl Response {
    /// A top-level `{"error": "..."}` response (every signer-path failure).
    pub fn error(msg: impl Into<String>) -> Self {
        Response {
            error: Some(msg.into()),
            ..Default::default()
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct LoadKeySignerResponse {
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub success: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Default, Serialize)]
pub struct SigningResponse {
    #[serde(rename = "signed_key", skip_serializing_if = "String::is_empty")]
    pub signed_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Default, Serialize)]
pub struct PingResponse {
    #[serde(rename = "signerLoaded")]
    pub signer_loaded: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct EnclaveMetricsResponse {
    pub cpu: EnclaveCpuTimes,
    pub memory: EnclaveMemoryStats,
}

#[derive(Debug, Default, Serialize)]
pub struct EnclaveCpuTimes {
    pub user: f64,
    pub nice: f64,
    pub system: f64,
    pub idle: f64,
    pub iowait: f64,
    pub irq: f64,
    pub softirq: f64,
}

#[derive(Debug, Default, Serialize)]
pub struct EnclaveMemoryStats {
    #[serde(rename = "totalBytes")]
    pub total_bytes: u64,
    #[serde(rename = "availableBytes")]
    pub available_bytes: u64,
    #[serde(rename = "freeBytes")]
    pub free_bytes: u64,
    #[serde(rename = "buffersBytes")]
    pub buffers_bytes: u64,
    #[serde(rename = "cachedBytes")]
    pub cached_bytes: u64,
}

// ===========================================================================
// HSM management sub-envelope
// ===========================================================================

/// Management request. Exactly one command must be set (enforced in dispatch).
#[derive(Debug, Default, Deserialize)]
pub struct HsmRequest {
    #[serde(default, deserialize_with = "body")]
    pub init: Option<Body<InitReq>>,
    #[serde(rename = "generateKey", default, deserialize_with = "body")]
    pub generate_key: Option<Body<GenerateKeyReq>>,
    #[serde(rename = "getPublicKey", default, deserialize_with = "body")]
    pub get_public_key: Option<Body<EmptyReq>>,
    #[serde(default, deserialize_with = "body")]
    pub unlock: Option<Body<UnlockReq>>,
    #[serde(default, deserialize_with = "body")]
    pub lock: Option<Body<EmptyReq>>,
    #[serde(rename = "setTime", default, deserialize_with = "body")]
    pub set_time: Option<Body<SetTimeReq>>,
    #[serde(default, deserialize_with = "body")]
    pub status: Option<Body<EmptyReq>>,
    #[serde(rename = "changePin", default, deserialize_with = "body")]
    pub change_pin: Option<Body<ChangePinReq>>,
    #[serde(rename = "addEntropy", default, deserialize_with = "body")]
    pub add_entropy: Option<Body<AddEntropyReq>>,
    #[serde(rename = "selfTest", default, deserialize_with = "body")]
    pub self_test: Option<Body<EmptyReq>>,
    #[serde(rename = "factoryReset", default, deserialize_with = "body")]
    pub factory_reset: Option<Body<FactoryResetReq>>,
    #[serde(rename = "rebootBootloader", default, deserialize_with = "body")]
    pub reboot_bootloader: Option<Body<RebootBootloaderReq>>,
}

impl HsmRequest {
    /// The unknown key of whichever command carried one.
    pub fn unknown_field(&self) -> Option<&str> {
        fn of<T>(command: &Option<Body<T>>) -> Option<&str> {
            command.as_ref()?.unknown.as_deref()
        }
        // Destructured so that a new command cannot be left out.
        let HsmRequest {
            init,
            generate_key,
            get_public_key,
            unlock,
            lock,
            set_time,
            status,
            change_pin,
            add_entropy,
            self_test,
            factory_reset,
            reboot_bootloader,
        } = self;
        of(init)
            .or_else(|| of(generate_key))
            .or_else(|| of(get_public_key))
            .or_else(|| of(unlock))
            .or_else(|| of(lock))
            .or_else(|| of(set_time))
            .or_else(|| of(status))
            .or_else(|| of(change_pin))
            .or_else(|| of(add_entropy))
            .or_else(|| of(self_test))
            .or_else(|| of(factory_reset))
            .or_else(|| of(reboot_bootloader))
    }
}

/// An empty-object command (`getPublicKey`, `lock`, `status`, `selfTest`).
#[derive(Debug, Default, Deserialize)]
pub struct EmptyReq {}

#[derive(Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct InitReq {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(rename = "maxRetries", default, deserialize_with = "optional_scalar")]
    pub max_retries: Option<u8>,
    #[serde(
        rename = "wipeOnLockout",
        default,
        deserialize_with = "optional_scalar"
    )]
    pub wipe_on_lockout: Option<bool>,
}

#[derive(Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GenerateKeyReq {
    #[serde(default, deserialize_with = "scalar")]
    pub force: bool,
    /// Current PIN — required to replace an existing CA key (`force`) on a
    /// `prodReady` device unless the firmware latched physical recovery at
    /// boot. Reuses the same verification and accounting as `hsm.unlock`.
    #[serde(default)]
    pub pin: Option<String>,
}

#[derive(Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UnlockReq {
    #[serde(default)]
    pub pin: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct SetTimeReq {
    #[serde(rename = "unixSeconds", default, deserialize_with = "scalar")]
    pub unix_seconds: i64,
}

#[derive(Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ChangePinReq {
    #[serde(rename = "currentPin", default)]
    pub current_pin: String,
    #[serde(rename = "newPin", default)]
    pub new_pin: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct AddEntropyReq {
    #[serde(default)]
    pub hex: String,
}

#[derive(Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FactoryResetReq {
    #[serde(default)]
    pub confirm: String,
    /// Current PIN — required to factory-reset a `prodLocked`/`prodReady`
    /// device unless the firmware latched physical recovery at boot. Reuses
    /// the same verification and accounting as `hsm.unlock`.
    #[serde(default)]
    pub pin: Option<String>,
}

#[derive(Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RebootBootloaderReq {
    /// Current PIN — required to reboot a `prodLocked`/`prodReady` device into
    /// the USB bootloader unless firmware latched physical recovery at boot.
    /// A locked-out device never accepts a PIN here.
    #[serde(default)]
    pub pin: Option<String>,
}

/// Management response. Like [`Response`], only the set variant is serialized;
/// `error` carries a structured [`HsmError`] (management errors stay inside the
/// `hsm` envelope, unlike signer-path errors which are top-level).
#[derive(Debug, Default, Serialize)]
pub struct HsmResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<HsmError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init: Option<InitResp>,
    #[serde(rename = "generateKey", skip_serializing_if = "Option::is_none")]
    pub generate_key: Option<GenerateKeyResp>,
    #[serde(rename = "getPublicKey", skip_serializing_if = "Option::is_none")]
    pub get_public_key: Option<PublicKeyResp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlock: Option<UnlockResp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock: Option<OkResp>,
    #[serde(rename = "setTime", skip_serializing_if = "Option::is_none")]
    pub set_time: Option<SetTimeResp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusResp>,
    #[serde(rename = "changePin", skip_serializing_if = "Option::is_none")]
    pub change_pin: Option<OkResp>,
    #[serde(rename = "addEntropy", skip_serializing_if = "Option::is_none")]
    pub add_entropy: Option<OkResp>,
    #[serde(rename = "selfTest", skip_serializing_if = "Option::is_none")]
    pub self_test: Option<SelfTestResp>,
    #[serde(rename = "factoryReset", skip_serializing_if = "Option::is_none")]
    pub factory_reset: Option<OkResp>,
    #[serde(rename = "rebootBootloader", skip_serializing_if = "Option::is_none")]
    pub reboot_bootloader: Option<OkResp>,
}

impl HsmResponse {
    /// Wrap a single command response (helper for the dispatcher).
    pub fn with(f: impl FnOnce(&mut HsmResponse)) -> Self {
        let mut r = HsmResponse::default();
        f(&mut r);
        r
    }

    /// A management error response.
    pub fn err(code: &str, message: impl Into<String>) -> Self {
        HsmResponse {
            error: Some(HsmError {
                code: code.into(),
                message: message.into(),
                remaining_attempts: None,
                backoff_ms: None,
            }),
            ..Default::default()
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct HsmError {
    pub code: String,
    pub message: String,
    #[serde(rename = "remainingAttempts", skip_serializing_if = "Option::is_none")]
    pub remaining_attempts: Option<u32>,
    #[serde(rename = "backoffMs", skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u32>,
}

#[derive(Debug, Default, Serialize)]
pub struct InitResp {
    pub ok: bool,
    pub mode: String,
}

#[derive(Debug, Default, Serialize)]
pub struct GenerateKeyResp {
    pub ok: bool,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

#[derive(Debug, Default, Serialize)]
pub struct PublicKeyResp {
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

#[derive(Debug, Default, Serialize)]
pub struct UnlockResp {
    pub ok: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct OkResp {
    pub ok: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct SetTimeResp {
    pub ok: bool,
    #[serde(rename = "uptimeMs")]
    pub uptime_ms: u64,
    #[serde(rename = "previousSet")]
    pub previous_set: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct StatusResp {
    pub state: String,
    pub mode: String,
    #[serde(rename = "keyPresent")]
    pub key_present: bool,
    /// SSH type of the stored CA key: `ecdsa-sha2-nistp384`, or `ssh-ed25519`
    /// for a key from earlier firmware that must be rotated before the device
    /// signs again. Absent without a key.
    #[serde(rename = "keyType", skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    pub unlocked: bool,
    #[serde(rename = "clockSet")]
    pub clock_set: bool,
    #[serde(rename = "unixSeconds", skip_serializing_if = "Option::is_none")]
    pub unix_seconds: Option<i64>,
    #[serde(rename = "uptimeMs")]
    pub uptime_ms: u64,
    #[serde(rename = "retryRemaining", skip_serializing_if = "Option::is_none")]
    pub retry_remaining: Option<u32>,
    #[serde(rename = "fwVersion")]
    pub fw_version: String,
    pub serial: String,
    #[serde(rename = "heapFreeBytes")]
    pub heap_free_bytes: u64,
    /// Per-device OTP wrapping secret present and loaded.
    #[serde(rename = "otpSecret")]
    pub otp_secret: bool,
    /// Voltage-glitch detectors armed (RP2350; false in the simulator).
    #[serde(rename = "glitchArmed")]
    pub glitch_armed: bool,
    /// Bootrom signed-boot enforcement burned in OTP (production devices).
    #[serde(rename = "secureBoot")]
    pub secure_boot: bool,
    /// The last chip reset was a glitch-detector trigger.
    #[serde(rename = "glitchReset")]
    pub glitch_reset: bool,
    /// The physical recovery strap was held at boot: recovery commands need no
    /// PIN, and the device neither unlocks nor signs until it is removed and
    /// the device reset.
    #[serde(rename = "physicalRecovery")]
    pub physical_recovery: bool,
    /// Some stored record is still a version 2 one, which is not
    /// authenticated. Absent once every record has been migrated.
    #[serde(rename = "legacyRecords", skip_serializing_if = "core::ops::Not::not")]
    pub legacy_records: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct SelfTestResp {
    pub ok: bool,
    pub tests: SelfTestDetails,
}

#[derive(Debug, Default, Serialize)]
pub struct SelfTestDetails {
    #[serde(rename = "p384Kat")]
    pub p384_kat: String,
    #[serde(rename = "sha2Kat")]
    pub sha2_kat: String,
    #[serde(rename = "aeadKat")]
    pub aead_kat: String,
    #[serde(rename = "drbgHealth")]
    pub drbg_health: String,
    #[serde(rename = "flashCrc")]
    pub flash_crc: String,
    #[serde(rename = "otpSecret")]
    pub otp_secret: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sign_request() {
        let j = r#"{"signSshKey":{"ssh_key":"ssh-ed25519 AAAA","key_id":"k","principals":["a"],"validity":"1h"}}"#;
        let r: Request = serde_json::from_str(j).unwrap();
        let s = r.sign_ssh_key.unwrap();
        assert_eq!(s.ssh_key, "ssh-ed25519 AAAA");
        assert_eq!(s.key_id, "k");
        assert_eq!(*s.principals, ["a"]);
        assert_eq!(s.validity, "1h");
        assert!(s.permissions.is_empty());
    }

    #[test]
    fn parses_hsm_request_and_notes_unknown_fields() {
        // An unknown key is noted at each level, for dispatch to refuse; the
        // rest still parses.
        let j = r#"{"hsm":{"setTime":{"unixSeconds":1700000000,"c":0},"b":0},"a":42}"#;
        let r = parse_request(j.as_bytes()).unwrap();
        assert_eq!(r.unknown.as_deref(), Some(r#""a""#));
        let h = r.args.hsm.unwrap();
        assert_eq!(h.unknown.as_deref(), Some(r#""b""#));
        let set_time = h.args.set_time.unwrap();
        assert_eq!(set_time.unknown.as_deref(), Some(r#""c""#));
        assert_eq!(set_time.unix_seconds, 1_700_000_000);

        let clean = r#"{"hsm":{"setTime":{"unixSeconds":1700000000}}}"#;
        let r = parse_request(clean.as_bytes()).unwrap();
        assert!(r.unknown.is_none());
        let h = r.args.hsm.unwrap();
        assert!(h.unknown.is_none() && h.set_time.as_ref().unwrap().unknown.is_none());
    }

    #[test]
    fn error_response_is_top_level() {
        let r = Response::error("boom");
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"error":"boom"}"#);
    }

    #[test]
    fn pong_serializes_signer_loaded() {
        let r = Response {
            pong: Some(PingResponse {
                signer_loaded: true,
            }),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"pong":{"signerLoaded":true}}"#
        );
    }

    #[test]
    fn missing_fields_default_like_go() {
        // No principals / validity: parses fine (validation catches it later).
        let j = r#"{"signSshKey":{"ssh_key":"x","key_id":"k"}}"#;
        let r: Request = serde_json::from_str(j).unwrap();
        let s = r.sign_ssh_key.unwrap();
        assert!(s.principals.is_empty());
        assert_eq!(s.validity, "");
    }

    // Breaks if a repeated map key starts merging values or keeping the first:
    // Go's encoding/json, and so cerberus, takes the last.
    #[test]
    fn duplicate_map_keys_take_the_last_value_as_in_go() {
        let j = r#"{"signSshKey":{"critical_options":{"source-address":"10.0.0.1/32","source-address":"0.0.0.0/0"},"permissions":{"permit-pty":"a","permit-pty":""}}}"#;
        let s = serde_json::from_str::<Request>(j)
            .unwrap()
            .sign_ssh_key
            .unwrap();
        assert_eq!(s.critical_options.len(), 1);
        assert_eq!(s.critical_options["source-address"], "0.0.0.0/0");
        assert_eq!(s.permissions["permit-pty"], "");
    }

    // A short wrong value must be reported as serde itself reports it: only long
    // strings are treated differently.
    #[test]
    fn wrong_types_are_reported_as_serde_reports_them() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Plain {
            #[serde(default)]
            force: bool,
            #[serde(default)]
            wipe: Option<bool>,
            #[serde(default)]
            retries: Option<u8>,
            #[serde(default)]
            unix: i64,
            #[serde(default)]
            principals: Vec<String>,
            #[serde(default)]
            permissions: BTreeMap<String, String>,
        }
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Bounded {
            #[serde(default, deserialize_with = "scalar")]
            force: bool,
            #[serde(default, deserialize_with = "optional_scalar")]
            wipe: Option<bool>,
            #[serde(default, deserialize_with = "optional_scalar")]
            retries: Option<u8>,
            #[serde(default, deserialize_with = "scalar")]
            unix: i64,
            #[serde(default)]
            principals: Principals,
            #[serde(default, deserialize_with = "bounded_map")]
            permissions: BTreeMap<String, String>,
        }
        let at_the_limit = format!("\"{}\"", "a".repeat(ECHO_MAX));
        let values = [
            at_the_limit.as_str(),
            "\"yes\"",
            "\"\"",
            "\"\u{e9}\"",
            "1",
            "-1",
            "256",
            "1.5",
            "1e300",
            "18446744073709551615",
            "true",
            "null",
            "[]",
            "[1]",
            "{}",
            r#"{"a":1}"#,
        ];
        for field in [
            "force",
            "wipe",
            "retries",
            "unix",
            "principals",
            "permissions",
        ] {
            for value in values {
                let line = format!(r#"{{"{field}":{value}}}"#);
                let plain = serde_json::from_str::<Plain>(&line).map_err(|e| e.to_string());
                let bounded = serde_json::from_str::<Bounded>(&line).map_err(|e| e.to_string());
                let (plain, bounded) = (plain.err(), bounded.err());
                let container = value.starts_with(['[', '{']);
                // Telling a string apart before reading it moves serde_json's
                // column for an array or object found in the wrong place.
                let without_column = |e: &Option<String>| {
                    e.as_deref()
                        .map(|e| e.split(" at line ").next().unwrap_or(e).to_string())
                };
                if container {
                    assert_eq!(without_column(&bounded), without_column(&plain), "{line}");
                } else {
                    assert_eq!(bounded, plain, "{line}");
                }
            }
        }
    }

    #[test]
    fn a_long_wrong_string_is_cut_in_every_typed_slot() {
        // The limit falls inside the two-byte character.
        let long = format!("{}\u{e9}{}", "a".repeat(ECHO_MAX - 1), "z".repeat(9000));
        let want = format!("string {:?}...", "a".repeat(ECHO_MAX - 1));
        for line in [
            r#"{"ping":"@"}"#,
            r#"{"signSshKey":"@"}"#,
            r#"{"hsm":"@"}"#,
            r#"{"hsm":{"status":"@"}}"#,
            r#"{"hsm":{"generateKey":{"force":"@"}}}"#,
            r#"{"hsm":{"init":{"maxRetries":"@"}}}"#,
            r#"{"hsm":{"init":{"wipeOnLockout":"@"}}}"#,
            r#"{"hsm":{"setTime":{"unixSeconds":"@"}}}"#,
            r#"{"signSshKey":{"principals":"@"}}"#,
            r#"{"signSshKey":{"permissions":"@"}}"#,
            r#"{"signSshKey":{"custom_attributes":"@"}}"#,
            r#"{"signSshKey":{"critical_options":"@"}}"#,
        ] {
            let e = serde_json::from_str::<Request>(&line.replace('@', &long))
                .expect_err(line)
                .to_string();
            assert!(e.starts_with("invalid type: "), "{e}");
            assert!(e.contains(&want), "{line}: {e}");
            assert!(e.len() < 200, "{line}: {} bytes", e.len());
        }
    }

    #[test]
    fn bodies_note_the_first_unknown_key_only() {
        let r: Request = serde_json::from_str(
            r#"{"other":1,"hsm":{"other":1,"init":{"mode":"dev","Mode":"prod","pinn":1}}}"#,
        )
        .unwrap();
        let h = r.hsm.unwrap();
        assert_eq!(h.init.as_ref().unwrap().mode, "dev");
        assert_eq!(h.unknown_field(), Some(r#""Mode""#));

        let r: Request =
            serde_json::from_str(r#"{"loadKeySigner":{"credentials":{"Token":"t","anything":1}}}"#)
                .unwrap();
        assert_eq!(r.load_key_signer.unwrap().unknown, None);
    }

    // Only enough principals and map entries to be refused are kept, and the
    // principals are still counted and type-checked to the end.
    #[test]
    fn oversized_lists_are_counted_but_not_kept() {
        let principals: Vec<String> = (0..3000).map(|i| format!("\"{i}\"")).collect();
        let entries: Vec<String> = (0..1000).map(|i| format!("\"{i}\":\"\"")).collect();
        let line = format!(
            r#"{{"principals":[{}],"permissions":{{{}}}}}"#,
            principals.join(","),
            entries.join(",")
        );
        let s: EnclaveSigningRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(s.principals.total(), 3000);
        assert_eq!(s.principals.len(), MAX_PRINCIPALS + 1);
        assert_eq!(s.permissions.len(), MAX_MAP_ENTRIES + 1);

        let mut bad = principals;
        bad.push("7".into());
        let line = format!(r#"{{"principals":[{}]}}"#, bad.join(","));
        assert!(serde_json::from_str::<EnclaveSigningRequest>(&line).is_err());
    }
}
