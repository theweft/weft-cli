// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! `weft check`: a dry run with the verifier itself, and `weft inspect`.
//!
//! The dry run evaluates documents exactly as a device with the given facts would on its first
//! start, so conflicts and rejections show up before a rollout (weft-design docs/05 §2.3b).

use std::fmt::Write as _;

use weft_verifier::cbor::{self, Limits};
use weft_verifier::cose::Sign1;
use weft_verifier::crypto::sha256;
use weft_verifier::doc::{self, Doc};
use weft_verifier::{DeviceFacts, Instruction, TrustAnchor, VerifierState, step};

use crate::{Error, hex, json};

/// A document file read from disk.
pub struct Input {
    pub name: String,
    pub bytes: Vec<u8>,
}

fn describe(bytes: &[u8]) -> String {
    let Ok(sign1) = Sign1::parse(bytes, &Limits::DEFAULT) else {
        return "not COSE_Sign1".into();
    };
    let Ok(value) = cbor::decode(&sign1.payload, &Limits::DEFAULT) else {
        return "payload not deterministic CBOR".into();
    };
    match doc::parse(&value) {
        Ok(Doc::Delegation { .. }) => "delegation".into(),
        Ok(Doc::Revocation { .. }) => "revocation".into(),
        Ok(Doc::Config { target, .. }) => format!(
            "config {} priority {} version {}",
            target.component, target.priority, target.version
        ),
        Ok(Doc::Deployment { target, .. }) => format!(
            "deployment {} priority {} version {}",
            target.component, target.priority, target.version
        ),
        Err(e) => format!("invalid document ({e:?})"),
    }
}

/// Runs the verifier over `inputs` for a device with `facts`. Returns the report and whether
/// it is clean (no rejections, conflicts or withheld components).
///
/// @relation(CLI-004, scope=function)
pub fn check(anchors: &[TrustAnchor], facts: &DeviceFacts, inputs: &[Input]) -> (String, bool) {
    let refs: Vec<&[u8]> = inputs.iter().map(|i| i.bytes.as_slice()).collect();
    let (_, d) = step(
        &VerifierState::default(),
        anchors,
        facts,
        &refs,
        &Limits::DEFAULT,
    );
    let mut out = String::new();
    let _ = writeln!(out, "documents:");
    for input in inputs {
        let digest = sha256(&input.bytes);
        let status = if d.accepted.contains(&digest) {
            "accepted".to_string()
        } else if d.superseded.contains(&digest) {
            "superseded".to_string()
        } else if d.ignored.contains(&digest) {
            "not for this device".to_string()
        } else if let Some(r) = d.rejected.iter().find(|r| r.digest == digest) {
            format!("REJECTED: {:?}", r.reason)
        } else {
            "duplicate".to_string()
        };
        let _ = writeln!(
            out,
            "  {}  {:<22} {}  [{}]",
            hex(digest.get(..4).unwrap_or_default()),
            status,
            describe(&input.bytes),
            input.name
        );
    }
    if !d.conflicts.is_empty() {
        let _ = writeln!(out, "conflicts:");
        for c in &d.conflicts {
            let _ = writeln!(
                out,
                "  {:?} in {} at /{} (priority {}), id {}",
                c.kind,
                c.component,
                c.path.join("/"),
                c.priority,
                hex(c.id.get(..8).unwrap_or_default())
            );
        }
    }
    if !d.withheld.is_empty() {
        let _ = writeln!(out, "withheld: {}", d.withheld.join(", "));
    }
    let _ = writeln!(out, "actions:");
    if d.actions.is_empty() {
        let _ = writeln!(out, "  none");
    }
    for action in &d.actions {
        match action {
            Instruction::Install {
                component,
                artifact,
            } => {
                let _ = writeln!(out, "  install {component} {}", hex(artifact));
            }
            Instruction::ApplyConfig {
                component, config, ..
            } => {
                let shown = cbor::decode(config, &Limits::DEFAULT)
                    .map_or_else(|_| "?".into(), |v| json::to_json(&v).to_string());
                let _ = writeln!(out, "  apply-config {component} {shown}");
            }
        }
    }
    let clean = d.rejected.is_empty() && d.conflicts.is_empty() && d.withheld.is_empty();
    (out, clean)
}

/// Shows a document: signer key id, algorithm and the payload as JSON.
///
/// @relation(CLI-003, scope=function)
pub fn inspect(bytes: &[u8]) -> Result<String, Error> {
    let sign1 = Sign1::parse(bytes, &Limits::DEFAULT)
        .map_err(|e| Error(format!("not a weft document: {e:?}")))?;
    let value = cbor::decode(&sign1.payload, &Limits::DEFAULT)
        .map_err(|e| Error(format!("payload: {e:?}")))?;
    let valid = match doc::parse(&value) {
        Ok(_) => "well-formed".to_string(),
        Err(e) => format!("INVALID ({e:?})"),
    };
    let pretty =
        serde_json::to_string_pretty(&json::to_json(&value)).map_err(|e| Error(e.to_string()))?;
    Ok(format!(
        "digest: {}\nsigned by key id: {}\nalgorithm: {}\ndocument: {valid}\n{pretty}\n",
        hex(&sha256(bytes)),
        hex(&sign1.kid),
        sign1.alg
    ))
}
