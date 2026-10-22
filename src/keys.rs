// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Key files.
//!
//! Text formats, so keys can be inspected and diffed:
//!
//! ```text
//! weft-secret-key-v1          weft-public-key-v1
//! alg: ed25519                alg: ed25519
//! seed: <64 hex digits>       key: <64 hex digits>
//!                             key-id: <32 hex digits>
//! ```
//!
//! Secret key files are created with owner-only permissions (0600 on Unix) and never
//! overwritten. Hardware-backed keys (TPM, HSM, PKCS#11) come later.

use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::SigningKey;
use weft_verifier::crypto::{Algorithm, PublicKey};

use crate::{Error, hex, unhex};

const SECRET_HEADER: &str = "weft-secret-key-v1";
const PUBLIC_HEADER: &str = "weft-public-key-v1";

/// A signing key and its public half.
pub struct Secret {
    pub signing: SigningKey,
    pub public: PublicKey,
}

fn public_of(signing: &SigningKey) -> PublicKey {
    PublicKey {
        alg: Algorithm::Ed25519,
        bytes: signing.verifying_key().to_bytes().to_vec(),
    }
}

fn fields(text: &str, header: &str) -> Result<Vec<(String, String)>, Error> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some(header) {
        return Err(Error(format!("not a {header} file")));
    }
    Ok(lines
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect())
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> Result<&'a str, Error> {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| Error(format!("missing `{name}`")))
}

/// Creates a new Ed25519 key from the operating system's random source.
///
/// @relation(CLI-001, scope=function)
pub fn generate() -> Result<Secret, Error> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| Error(format!("no randomness: {e}")))?;
    let signing = SigningKey::from_bytes(&seed);
    let public = public_of(&signing);
    Ok(Secret { signing, public })
}

/// Writes the secret key to a new file, readable only by its owner.
///
/// @relation(CLI-001, scope=function)
pub fn write_secret(path: &Path, secret: &Secret) -> Result<(), Error> {
    let text = format!(
        "{SECRET_HEADER}\nalg: ed25519\nseed: {}\n",
        hex(&secret.signing.to_bytes())
    );
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| Error(format!("{}: {e}", path.display())))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| Error(format!("{}: {e}", path.display())))
}

/// The public key file's contents.
pub fn public_text(public: &PublicKey) -> String {
    format!(
        "{PUBLIC_HEADER}\nalg: ed25519\nkey: {}\nkey-id: {}\n",
        hex(&public.bytes),
        hex(&public.key_id())
    )
}

/// Reads a secret key file.
pub fn read_secret(path: &Path) -> Result<Secret, Error> {
    let text = fs::read_to_string(path).map_err(|e| Error(format!("{}: {e}", path.display())))?;
    let fields = fields(&text, SECRET_HEADER)?;
    if field(&fields, "alg")? != "ed25519" {
        return Err(Error("only ed25519 keys are supported".into()));
    }
    let seed: [u8; 32] = unhex(field(&fields, "seed")?)?
        .try_into()
        .map_err(|_| Error("seed must be 32 bytes".into()))?;
    let signing = SigningKey::from_bytes(&seed);
    let public = public_of(&signing);
    Ok(Secret { signing, public })
}

/// Reads a public key file, or the public half of a secret key file.
pub fn read_public(path: &Path) -> Result<PublicKey, Error> {
    let text = fs::read_to_string(path).map_err(|e| Error(format!("{}: {e}", path.display())))?;
    if text.trim_start().starts_with(SECRET_HEADER) {
        return Ok(read_secret(path)?.public);
    }
    let fields = fields(&text, PUBLIC_HEADER)?;
    if field(&fields, "alg")? != "ed25519" {
        return Err(Error("only ed25519 keys are supported".into()));
    }
    let bytes = unhex(field(&fields, "key")?)?;
    if bytes.len() != 32 {
        return Err(Error("ed25519 public keys are 32 bytes".into()));
    }
    let public = PublicKey {
        alg: Algorithm::Ed25519,
        bytes,
    };
    if let Ok(id) = field(&fields, "key-id")
        && unhex(id)? != public.key_id()
    {
        return Err(Error("key-id does not match the key".into()));
    }
    Ok(public)
}
