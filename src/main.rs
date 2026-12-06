// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! `weft`: the operator tool. Creates keys, signs documents and checks them with the verifier
//! before they reach a device. Private keys belong here, never on devices.
// A binary: every error ends up as a message to the user, so no per-function error docs.
#![allow(clippy::missing_errors_doc)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use weft_verifier::crypto::sha256;
use weft_verifier::rights::{Action, default_profile};
use weft_verifier::{DeviceFacts, TrustAnchor};

mod check;
mod docs;
mod json;
mod keys;

/// An error shown to the user.
#[derive(Debug)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Parses hex (whitespace and an optional `0x` prefix are ignored).
pub fn unhex(text: &str) -> Result<Vec<u8>, Error> {
    let clean: String = text
        .trim()
        .trim_start_matches("0x")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if !clean.len().is_multiple_of(2) {
        return Err(Error("odd number of hex digits".into()));
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            clean
                .get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| Error(format!("invalid hex: {text}")))
        })
        .collect()
}

#[derive(Parser)]
#[command(
    name = "weft",
    version,
    about = "Keys, signed documents and dry runs for weft"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create or show keys.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Delegate a subset of the issuer's rights to another key.
    Delegate(DelegateArgs),
    /// Sign a configuration fragment.
    Config(ConfigArgs),
    /// Sign a deployment (which artifact a component runs).
    Deploy(DeployArgs),
    /// Revoke a key (trust anchors only).
    Revoke(RevokeArgs),
    /// Show documents.
    Inspect {
        /// Document files.
        files: Vec<PathBuf>,
    },
    /// Dry run: what a device with these facts would decide. Exits 1 on rejections,
    /// conflicts or withheld components.
    Check(CheckArgs),
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Create `<name>.key` (secret, owner-only) and `<name>.pub`.
    New {
        /// Path prefix of the two files.
        name: PathBuf,
    },
    /// Print the public key file for a key file.
    Show {
        /// Secret or public key file.
        file: PathBuf,
    },
}

#[derive(Args)]
struct Common {
    /// Tenant the document belongs to.
    #[arg(long, env = "WEFT_TENANT")]
    tenant: String,
    /// Secret key that signs the document.
    #[arg(long)]
    key: PathBuf,
    /// Issue time in seconds since the Unix epoch (default: now).
    #[arg(long)]
    issued_at: Option<u64>,
    /// Output file.
    #[arg(long, short)]
    out: PathBuf,
}

#[derive(Args)]
struct TargetArgs {
    /// Priority: a number or a default profile name (fleet, group, site, device, local).
    #[arg(long)]
    priority: String,
    /// Component, e.g. `app/pump`.
    #[arg(long)]
    component: String,
    /// Only devices with this label (`key=value`, repeatable).
    #[arg(long = "select", value_name = "KEY=VALUE")]
    selector: Vec<String>,
    /// Version. A new version replaces the previous document of the same issuer, priority and
    /// component completely (merging happens across priorities, not across versions).
    #[arg(long)]
    version: u64,
}

#[derive(Args)]
struct DelegateArgs {
    #[command(flatten)]
    common: Common,
    /// Public key file of the key that receives the rights.
    #[arg(long)]
    to: PathBuf,
    /// Allowed actions: config.write, deploy, delegate, locks.override (comma-separated).
    #[arg(long, value_delimiter = ',', default_value = "config.write")]
    actions: Vec<String>,
    /// Priority range: `30..50`, `site..local` or a single priority.
    #[arg(long)]
    priorities: String,
    /// Component patterns: `*`, `prefix/*` or a name (repeatable).
    #[arg(long = "components", default_value = "*")]
    components: Vec<String>,
    /// Permission grants the key may give in deployments: patterns like `hw:*`, `pub:tel/*` or
    /// exact grants (repeatable). Without it the key grants nothing.
    #[arg(long = "grantable", value_name = "PATTERN")]
    grantable: Vec<String>,
    /// Documents must select this label (`key=value`, repeatable).
    #[arg(long = "require-label", value_name = "KEY=VALUE")]
    labels: Vec<String>,
    /// Validity in days from the issue time.
    #[arg(long, default_value_t = 365)]
    valid_days: u64,
}

#[derive(Args)]
struct ConfigArgs {
    #[command(flatten)]
    common: Common,
    #[command(flatten)]
    target: TargetArgs,
    /// JSON file with the (partial) values; merge patch semantics, null deletes.
    #[arg(long)]
    values: PathBuf,
    /// Lock this path, e.g. `limits/max` (repeatable).
    #[arg(long = "lock", value_name = "PATH")]
    locks: Vec<String>,
}

#[derive(Args)]
struct DeployArgs {
    #[command(flatten)]
    common: Common,
    #[command(flatten)]
    target: TargetArgs,
    /// Artifact: its SHA-256 in hex, or `@file` to hash a file.
    #[arg(long, required_unless_present = "absent", conflicts_with = "absent")]
    artifact: Option<String>,
    /// The component is absent: remove it where it is installed.
    #[arg(long)]
    absent: bool,
    /// Permission grant for the component, e.g. `hw:adc.0` (repeatable); the signing key must
    /// be allowed to grant it.
    #[arg(long = "grant", value_name = "GRANT", conflicts_with = "absent")]
    grants: Vec<String>,
    /// Activate only in this daily UTC window, `HH:MM-HH:MM` (repeatable; may cross
    /// midnight). With no gate the update activates as soon as it is installed.
    #[arg(long = "window", value_name = "HH:MM-HH:MM")]
    windows: Vec<String>,
    /// Activate when no app holds an inhibitor lock against shutdown. Any one gate that is open
    /// is enough.
    #[arg(long)]
    when_not_inhibited: bool,
}

#[derive(Args)]
struct RevokeArgs {
    #[command(flatten)]
    common: Common,
    /// Public key file of the key to revoke.
    #[arg(long)]
    revoke: PathBuf,
}

#[derive(Args)]
struct CheckArgs {
    /// Tenant of the device.
    #[arg(long, env = "WEFT_TENANT")]
    tenant: String,
    /// Trust anchor public key file (repeatable).
    #[arg(long = "anchor", required = true)]
    anchors: Vec<PathBuf>,
    /// Device label (`key=value`, repeatable).
    #[arg(long = "label", value_name = "KEY=VALUE")]
    labels: Vec<String>,
    /// Trusted time in seconds since the Unix epoch (default: now).
    #[arg(long)]
    time: Option<u64>,
    /// What the device already runs: `component=sha256-hex` (repeatable); shows removals and
    /// skips installs already done.
    #[arg(long = "installed", value_name = "COMPONENT=SHA256")]
    installed: Vec<String>,
    /// Document files.
    #[arg(required = true)]
    files: Vec<PathBuf>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn pairs(items: &[String]) -> Result<BTreeMap<String, String>, Error> {
    items
        .iter()
        .map(|item| {
            item.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| Error(format!("expected key=value, got `{item}`")))
        })
        .collect()
}

fn priority(text: &str) -> Result<u16, Error> {
    Ok(match text {
        "fleet" => default_profile::FLEET,
        "group" => default_profile::GROUP,
        "site" => default_profile::SITE,
        "device" => default_profile::DEVICE,
        "local" => default_profile::LOCAL,
        n => n.parse().map_err(|_| {
            Error(format!(
                "priority `{n}`: a number 0..65535 or a profile name"
            ))
        })?,
    })
}

fn priority_range(text: &str) -> Result<(u16, u16), Error> {
    let (lo, hi) = text.split_once("..").unwrap_or((text, text));
    let range = (priority(lo)?, priority(hi)?);
    if range.0 > range.1 {
        return Err(Error(format!("empty priority range `{text}`")));
    }
    Ok(range)
}

fn write(path: &PathBuf, bytes: &[u8]) -> Result<(), Error> {
    fs::write(path, bytes).map_err(|e| Error(format!("{}: {e}", path.display())))?;
    println!("wrote {} ({})", path.display(), hex(&sha256(bytes)));
    Ok(())
}

fn read(path: &PathBuf) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|e| Error(format!("{}: {e}", path.display())))
}

fn sign_and_write(common: &Common, document: &weft_verifier::cbor::Value) -> Result<(), Error> {
    let secret = keys::read_secret(&common.key)?;
    write(&common.out, &docs::sign(&secret, document)?)
}

#[allow(clippy::too_many_lines)] // one arm per subcommand, each short
fn run(cli: Cli) -> Result<ExitCode, Error> {
    match cli.command {
        Command::Key(KeyCommand::New { name }) => {
            let secret = keys::generate()?;
            let (sk, pk) = (name.with_extension("key"), name.with_extension("pub"));
            if pk.exists() {
                return Err(Error(format!("{} already exists", pk.display())));
            }
            keys::write_secret(&sk, &secret)?;
            fs::write(&pk, keys::public_text(&secret.public))
                .map_err(|e| Error(format!("{}: {e}", pk.display())))?;
            println!(
                "wrote {} (secret, keep it safe) and {}\nkey id: {}",
                sk.display(),
                pk.display(),
                hex(&secret.public.key_id())
            );
        }
        Command::Key(KeyCommand::Show { file }) => {
            print!("{}", keys::public_text(&keys::read_public(&file)?));
        }
        Command::Delegate(a) => {
            for action in &a.actions {
                if Action::parse(action).is_none() {
                    return Err(Error(format!("unknown action `{action}`")));
                }
            }
            let issued_at = a.common.issued_at.unwrap_or_else(now);
            let labels = pairs(&a.labels)?;
            let grant = docs::Grant {
                actions: &a.actions,
                priorities: priority_range(&a.priorities)?,
                components: &a.components,
                grantable: &a.grantable,
                labels: &labels,
                not_before: issued_at,
                not_after: issued_at.saturating_add(a.valid_days.saturating_mul(86_400)),
            };
            let header = docs::Header {
                tenant: &a.common.tenant,
                issued_at,
            };
            let document = docs::delegation(&header, &keys::read_public(&a.to)?, &grant)?;
            sign_and_write(&a.common, &document)?;
        }
        Command::Config(a) => {
            let text = fs::read_to_string(&a.values)
                .map_err(|e| Error(format!("{}: {e}", a.values.display())))?;
            let values: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| Error(format!("{}: {e}", a.values.display())))?;
            let selector = pairs(&a.target.selector)?;
            let target = docs::Target {
                priority: priority(&a.target.priority)?,
                component: &a.target.component,
                selector: &selector,
                version: a.target.version,
            };
            let locks: Vec<Vec<String>> = a
                .locks
                .iter()
                .map(|p| p.split('/').map(String::from).collect())
                .collect();
            let header = docs::Header {
                tenant: &a.common.tenant,
                issued_at: a.common.issued_at.unwrap_or_else(now),
            };
            let document = docs::config(&header, &target, json::to_cbor(&values)?, &locks)?;
            sign_and_write(&a.common, &document)?;
        }
        Command::Deploy(a) => {
            let artifact: Option<[u8; 32]> = match a.artifact.as_deref() {
                None => None,
                Some(spec) => Some(match spec.strip_prefix('@') {
                    Some(file) => sha256(&read(&PathBuf::from(file))?),
                    None => unhex(spec)?
                        .try_into()
                        .map_err(|_| Error("artifact digest must be 32 bytes (SHA-256)".into()))?,
                }),
            };
            let selector = pairs(&a.target.selector)?;
            let target = docs::Target {
                priority: priority(&a.target.priority)?,
                component: &a.target.component,
                selector: &selector,
                version: a.target.version,
            };
            let header = docs::Header {
                tenant: &a.common.tenant,
                issued_at: a.common.issued_at.unwrap_or_else(now),
            };
            let mut activation = a
                .windows
                .iter()
                .map(|w| docs::Gate::window(w))
                .collect::<Result<Vec<_>, _>>()?;
            if a.when_not_inhibited {
                activation.push(docs::Gate::NoInhibitors);
            }
            let document = docs::deployment(&header, &target, artifact, &a.grants, &activation)?;
            sign_and_write(&a.common, &document)?;
        }
        Command::Revoke(a) => {
            let header = docs::Header {
                tenant: &a.common.tenant,
                issued_at: a.common.issued_at.unwrap_or_else(now),
            };
            let document = docs::revocation(&header, &keys::read_public(&a.revoke)?)?;
            sign_and_write(&a.common, &document)?;
        }
        Command::Inspect { files } => {
            for file in files {
                println!("== {}", file.display());
                print!("{}", check::inspect(&read(&file)?)?);
            }
        }
        Command::Check(a) => {
            let anchors = a
                .anchors
                .iter()
                .map(|p| {
                    Ok(TrustAnchor {
                        tenant: a.tenant.clone(),
                        key: keys::read_public(p)?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            let installed = pairs(&a.installed)?
                .into_iter()
                .map(|(component, digest)| {
                    let digest: [u8; 32] = unhex(&digest)?.try_into().map_err(|_| {
                        Error(format!("installed {component}: digest must be 32 bytes"))
                    })?;
                    Ok((component, digest))
                })
                .collect::<Result<_, Error>>()?;
            let facts = DeviceFacts {
                tenant: a.tenant.clone(),
                labels: pairs(&a.labels)?,
                trusted_time: a.time.unwrap_or_else(now),
                installed,
                ..DeviceFacts::default()
            };
            let inputs = a
                .files
                .iter()
                .map(|p| {
                    Ok(check::Input {
                        name: p.display().to_string(),
                        bytes: read(p)?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            let (report, clean) = check::check(&anchors, &facts, &inputs);
            print!("{report}");
            if !clean {
                return Ok(ExitCode::from(1));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("weft: {e}");
            ExitCode::from(2)
        }
    }
}
