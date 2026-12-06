// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Building and signing documents in weft-verifier's format (weft-verifier `doc` module).
//!
//! Every document is parsed back with `weft_verifier::doc::parse` before it is signed, so the
//! tool cannot produce a document the verifier would reject as malformed.

use std::collections::BTreeMap;

use ed25519_dalek::Signer;
use weft_verifier::cbor::{self, Value};
use weft_verifier::crypto::PublicKey;
use weft_verifier::{cose, doc};

use crate::Error;
use crate::keys::Secret;

/// Fields every document carries.
pub struct Header<'a> {
    pub tenant: &'a str,
    pub issued_at: u64,
}

/// What a config fragment or deployment applies to.
pub struct Target<'a> {
    pub priority: u16,
    pub component: &'a str,
    pub selector: &'a BTreeMap<String, String>,
    pub version: u64,
}

/// Rights granted by a delegation.
pub struct Grant<'a> {
    pub actions: &'a [String],
    pub priorities: (u16, u16),
    pub components: &'a [String],
    /// Patterns of the permission grants the key may give in deployments; empty: none.
    pub grantable: &'a [String],
    pub labels: &'a BTreeMap<String, String>,
    pub not_before: u64,
    pub not_after: u64,
}

fn int(n: u64) -> Result<Value, Error> {
    i64::try_from(n)
        .map(Value::Int)
        .map_err(|_| Error(format!("{n} is too large")))
}

fn texts(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::text(s)).collect())
}

fn string_map(map: &BTreeMap<String, String>) -> Value {
    Value::Map(
        map.iter()
            .map(|(k, v)| (Value::text(k), Value::text(v)))
            .collect(),
    )
}

fn header(kind: &str, h: &Header<'_>) -> Result<Vec<(Value, Value)>, Error> {
    Ok(vec![
        (Value::text("v"), Value::Int(doc::FORMAT_VERSION)),
        (Value::text("type"), Value::text(kind)),
        (Value::text("tenant"), Value::text(h.tenant)),
        (Value::text("issued_at"), int(h.issued_at)?),
    ])
}

fn target(fields: &mut Vec<(Value, Value)>, t: &Target<'_>) -> Result<(), Error> {
    fields.push((Value::text("priority"), Value::Int(i64::from(t.priority))));
    fields.push((Value::text("component"), Value::text(t.component)));
    if !t.selector.is_empty() {
        fields.push((Value::text("selector"), string_map(t.selector)));
    }
    fields.push((Value::text("version"), int(t.version)?));
    Ok(())
}

/// A delegation of `grant` to `subject`.
pub fn delegation(h: &Header<'_>, subject: &PublicKey, grant: &Grant<'_>) -> Result<Value, Error> {
    let mut rights = vec![
        (Value::text("actions"), texts(grant.actions)),
        (
            Value::text("priorities"),
            Value::Array(vec![
                Value::Int(i64::from(grant.priorities.0)),
                Value::Int(i64::from(grant.priorities.1)),
            ]),
        ),
        (Value::text("components"), texts(grant.components)),
        (Value::text("not_before"), int(grant.not_before)?),
        (Value::text("not_after"), int(grant.not_after)?),
    ];
    if !grant.labels.is_empty() {
        rights.push((Value::text("labels"), string_map(grant.labels)));
    }
    if !grant.grantable.is_empty() {
        rights.push((Value::text("grantable"), texts(grant.grantable)));
    }
    let mut fields = header("delegation", h)?;
    fields.push((
        Value::text("subject"),
        Value::map([
            ("alg", Value::Int(subject.alg.cose_id())),
            ("key", Value::Bytes(subject.bytes.clone())),
        ]),
    ));
    fields.push((Value::text("rights"), Value::Map(rights)));
    Ok(Value::Map(fields))
}

/// A config fragment.
pub fn config(
    h: &Header<'_>,
    t: &Target<'_>,
    values: Value,
    locks: &[Vec<String>],
) -> Result<Value, Error> {
    let mut fields = header("config", h)?;
    target(&mut fields, t)?;
    fields.push((Value::text("values"), values));
    if !locks.is_empty() {
        fields.push((
            Value::text("locks"),
            Value::Array(locks.iter().map(|p| texts(p)).collect()),
        ));
    }
    Ok(Value::Map(fields))
}

/// One alternative of a deployment's activation policy: when the installed artifact may take
/// effect (weft-design docs/24 §3.5). The executor opens the gate when any one is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// A daily UTC window, `[from, to)` in minutes after midnight; across midnight if
    /// `from > to`.
    Window {
        /// Start, inclusive.
        from: u16,
        /// End, exclusive.
        to: u16,
    },
    /// No app holds an inhibitor lock that blocks shutdown.
    NoInhibitors,
}

impl Gate {
    /// Parses `HH:MM-HH:MM` (UTC) as a window.
    ///
    /// # Errors
    ///
    /// When it is not two different times of day.
    pub fn window(text: &str) -> Result<Gate, Error> {
        let bad = || Error(format!("window `{text}`: expected HH:MM-HH:MM (UTC)"));
        let time = |t: &str| -> Option<u16> {
            let (h, m) = t.split_once(':')?;
            let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
            (h < 24 && m < 60 && t.len() == 5).then_some(h * 60 + m)
        };
        let (from, to) = text.split_once('-').ok_or_else(bad)?;
        let (from, to) = (time(from).ok_or_else(bad)?, time(to).ok_or_else(bad)?);
        if from == to {
            return Err(Error(format!("window `{text}` is empty")));
        }
        Ok(Gate::Window { from, to })
    }

    fn value(self) -> Value {
        match self {
            Gate::Window { from, to } => Value::map([
                ("gate", Value::text("window")),
                ("from", Value::Int(i64::from(from))),
                ("to", Value::Int(i64::from(to))),
            ]),
            Gate::NoInhibitors => Value::map([("gate", Value::text("no_inhibitors"))]),
        }
    }
}

/// A deployment of the artifact with this SHA-256 (`None`: the component is absent, i.e.
/// removed), with permission `grants`, taking effect when any of `activation` allows it (none:
/// as soon as it is installed).
///
/// @relation(CLI-006, CLI-007, scope=function)
pub fn deployment(
    h: &Header<'_>,
    t: &Target<'_>,
    artifact: Option<[u8; 32]>,
    grants: &[String],
    activation: &[Gate],
) -> Result<Value, Error> {
    let mut fields = header("deployment", h)?;
    target(&mut fields, t)?;
    match artifact {
        Some(a) => fields.push((Value::text("artifact"), Value::Bytes(a.to_vec()))),
        None => fields.push((Value::text("absent"), Value::Bool(true))),
    }
    if !grants.is_empty() {
        fields.push((Value::text("grants"), texts(grants)));
    }
    if !activation.is_empty() {
        fields.push((
            Value::text("activation"),
            Value::Array(activation.iter().map(|g| g.value()).collect()),
        ));
    }
    Ok(Value::Map(fields))
}

/// A revocation of `key`.
pub fn revocation(h: &Header<'_>, key: &PublicKey) -> Result<Value, Error> {
    let mut fields = header("revocation", h)?;
    fields.push((Value::text("key_id"), Value::Bytes(key.key_id().to_vec())));
    Ok(Value::Map(fields))
}

/// Checks `document` against the verifier's parser, then signs it as `COSE_Sign1`.
///
/// @relation(CLI-002, CLI-005, scope=function)
pub fn sign(secret: &Secret, document: &Value) -> Result<Vec<u8>, Error> {
    doc::parse(document)
        .map_err(|e| Error(format!("the verifier would reject this document: {e:?}")))?;
    let enc = |e: cbor::CborError| Error(format!("encoding: {e:?}"));
    let payload = cbor::encode(document).map_err(enc)?;
    let protected = cose::protected_header(secret.public.alg.cose_id(), &secret.public.key_id())
        .map_err(enc)?;
    let tbs = cose::sig_structure(&protected, &payload).map_err(enc)?;
    let signature = secret.signing.sign(&tbs).to_bytes();
    cose::encode_sign1(&protected, &payload, &signature).map_err(enc)
}
