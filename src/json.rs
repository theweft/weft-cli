// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! JSON for people, CBOR for devices.
//!
//! Configuration values are written as JSON and stored as deterministic CBOR. Only what the
//! verifier accepts converts: integers, strings, booleans, null (delete in merge patch),
//! arrays and objects. Floats are rejected.

use serde_json::{Map, Number, Value as Json};
use weft_verifier::cbor::Value;

use crate::{Error, hex};

/// JSON value to CBOR value.
pub fn to_cbor(json: &Json) -> Result<Value, Error> {
    Ok(match json {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Number(n) => Value::Int(
            n.as_i64()
                .ok_or_else(|| Error(format!("{n}: only integers in i64 range are allowed")))?,
        ),
        Json::String(s) => Value::text(s),
        Json::Array(items) => Value::Array(items.iter().map(to_cbor).collect::<Result<_, _>>()?),
        Json::Object(map) => Value::Map(
            map.iter()
                .map(|(k, v)| Ok((Value::text(k), to_cbor(v)?)))
                .collect::<Result<_, Error>>()?,
        ),
    })
}

/// CBOR value to JSON, for display. Byte strings become `"h'…'"`, non-text map keys their
/// display form.
pub fn to_json(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Int(i) => Json::Number(Number::from(*i)),
        Value::Text(s) => Json::String(s.clone()),
        Value::Bytes(b) => Json::String(format!("h'{}'", hex(b))),
        Value::Array(items) => Json::Array(items.iter().map(to_json).collect()),
        Value::Map(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                let key = match k {
                    Value::Text(s) => s.clone(),
                    other => to_json(other).to_string(),
                };
                map.insert(key, to_json(v));
            }
            Json::Object(map)
        }
    }
}
