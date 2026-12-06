// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The `weft` binary end to end: keys, documents, inspect and dry runs.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn weft(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_weft"))
        .current_dir(dir)
        .env("WEFT_TENANT", "acme")
        .args(args)
        .output()
        .unwrap()
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let out = weft(dir, args);
    assert!(
        out.status.success(),
        "weft {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn json(dir: &Path, name: &str, text: &str) {
    fs::write(dir.join(name), text).unwrap();
}

/// Root key, a site key with site rights, fleet config v1/v2, a deployment, a tie.
fn fleet(d: &Path) {
    for k in ["root", "site-a", "site-b"] {
        ok(d, &["key", "new", k]);
    }
    for k in ["site-a", "site-b"] {
        ok(
            d,
            &[
                "delegate",
                "--key",
                "root.key",
                "--to",
                &format!("{k}.pub"),
                "--priorities",
                "site",
                "-o",
                &format!("del-{k}.cose"),
            ],
        );
    }
    json(d, "v1.json", r#"{"rate": 5, "mode": "auto"}"#);
    json(d, "v2.json", r#"{"rate": 7, "mode": "auto"}"#);
    json(d, "a.json", r#"{"limit": 10}"#);
    json(d, "b.json", r#"{"limit": 20}"#);
    ok(
        d,
        &[
            "config",
            "--key",
            "root.key",
            "--priority",
            "fleet",
            "--component",
            "app",
            "--version",
            "1",
            "--values",
            "v1.json",
            "-o",
            "cfg1.cose",
        ],
    );
    ok(
        d,
        &[
            "config",
            "--key",
            "root.key",
            "--priority",
            "fleet",
            "--component",
            "app",
            "--version",
            "2",
            "--values",
            "v2.json",
            "-o",
            "cfg2.cose",
        ],
    );
    for (k, v) in [("site-a", "a"), ("site-b", "b")] {
        ok(
            d,
            &[
                "config",
                "--key",
                &format!("{k}.key"),
                "--priority",
                "site",
                "--component",
                "app",
                "--select",
                "line=l1",
                "--version",
                "1",
                "--values",
                &format!("{v}.json"),
                "-o",
                &format!("tie-{v}.cose"),
            ],
        );
    }
    fs::write(d.join("fw.bin"), b"firmware").unwrap();
    ok(
        d,
        &[
            "deploy",
            "--key",
            "root.key",
            "--priority",
            "fleet",
            "--component",
            "app",
            "--version",
            "1",
            "--artifact",
            "@fw.bin",
            "-o",
            "dep.cose",
        ],
    );
}

const ALL: [&str; 7] = [
    "del-site-a.cose",
    "del-site-b.cose",
    "cfg1.cose",
    "cfg2.cose",
    "tie-a.cose",
    "tie-b.cose",
    "dep.cose",
];

/// @relation(CLI-001, scope=function)
#[test]
fn keys_are_created_owner_only_and_never_overwritten() {
    let d = dir("keys");
    let out = ok(&d, &["key", "new", "root"]);
    assert!(out.contains("key id: "));
    let secret = fs::read_to_string(d.join("root.key")).unwrap();
    assert!(secret.starts_with("weft-secret-key-v1"));
    assert!(
        !out.contains(secret.lines().nth(2).unwrap()),
        "secret printed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(d.join("root.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!weft(&d, &["key", "new", "root"]).status.success());
    let shown = ok(&d, &["key", "show", "root.key"]);
    assert_eq!(shown, fs::read_to_string(d.join("root.pub")).unwrap());
}

/// @relation(CLI-002, CLI-004, scope=function)
#[test]
fn dry_run_applies_the_newest_fleet_config_and_installs() {
    let d = dir("clean");
    fleet(&d);
    let out = ok(
        &d,
        &[
            "check",
            "--anchor",
            "root.pub",
            "--label",
            "line=l2",
            "del-site-a.cose",
            "cfg1.cose",
            "cfg2.cose",
            "dep.cose",
            "tie-a.cose",
        ],
    );
    assert!(
        out.contains(r#"apply-config app {"mode":"auto","rate":7}"#),
        "{out}"
    );
    assert!(out.contains("install app "), "{out}");
    assert!(out.contains("superseded"), "{out}");
    assert!(out.contains("not for this device"), "{out}");
}

/// @relation(CLI-004, scope=function)
#[test]
fn dry_run_reports_ties_and_exits_with_failure() {
    let d = dir("tie");
    fleet(&d);
    let mut args = vec!["check", "--anchor", "root.pub", "--label", "line=l1"];
    args.extend(ALL);
    let out = weft(&d, &args);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("Tie in app at /limit (priority 30)"),
        "{text}"
    );
}

/// @relation(CLI-004, scope=function)
#[test]
fn dry_run_rejects_forged_documents() {
    let d = dir("forged");
    fleet(&d);
    let mut bytes = fs::read(d.join("cfg2.cose")).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(d.join("forged.cose"), bytes).unwrap();
    let out = weft(&d, &["check", "--anchor", "root.pub", "forged.cose"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("REJECTED: BadSignature")
    );
}

/// @relation(CLI-002, scope=function)
#[test]
fn invalid_input_is_refused_before_signing() {
    let d = dir("invalid");
    ok(&d, &["key", "new", "root"]);
    json(&d, "float.json", r#"{"rate": 1.5}"#);
    let out = weft(
        &d,
        &[
            "config",
            "--key",
            "root.key",
            "--priority",
            "fleet",
            "--component",
            "app",
            "--version",
            "1",
            "--values",
            "float.json",
            "-o",
            "x.cose",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(!d.join("x.cose").exists());
    json(&d, "ok.json", "{}");
    for bad in [
        &["--priority", "nowhere"][..],
        &["--priority", "fleet", "--component", "app/*"][..],
    ] {
        let mut args = vec![
            "config",
            "--key",
            "root.key",
            "--version",
            "1",
            "--values",
            "ok.json",
            "-o",
            "y.cose",
        ];
        args.extend_from_slice(bad);
        if !bad.contains(&"--component") {
            args.extend(["--component", "app"]);
        }
        assert_eq!(weft(&d, &args).status.code(), Some(2), "{bad:?}");
    }
    assert!(!d.join("y.cose").exists());
}

/// @relation(CLI-003, scope=function)
#[test]
fn inspect_shows_signer_and_contents() {
    let d = dir("inspect");
    fleet(&d);
    let out = ok(&d, &["inspect", "cfg2.cose"]);
    let pub_text = fs::read_to_string(d.join("root.pub")).unwrap();
    let kid = pub_text
        .lines()
        .find_map(|l| l.strip_prefix("key-id: "))
        .unwrap();
    assert!(out.contains(&format!("signed by key id: {kid}")), "{out}");
    assert!(out.contains("\"rate\": 7"), "{out}");
    assert!(out.contains("document: well-formed"), "{out}");
}

/// @relation(CLI-005, scope=function)
#[test]
fn same_inputs_same_document_bytes() {
    let d = dir("deterministic");
    ok(&d, &["key", "new", "root"]);
    json(&d, "v.json", r#"{"b": 1, "a": [true, null, "x"]}"#);
    for out in ["one.cose", "two.cose"] {
        ok(
            &d,
            &[
                "config",
                "--key",
                "root.key",
                "--priority",
                "40",
                "--component",
                "app",
                "--version",
                "3",
                "--issued-at",
                "1800000000",
                "--values",
                "v.json",
                "-o",
                out,
            ],
        );
    }
    assert_eq!(
        fs::read(d.join("one.cose")).unwrap(),
        fs::read(d.join("two.cose")).unwrap()
    );
}

/// A deployment signed with a night window or "no inhibitor locks" carries the policy, and the
/// dry run shows it; bad windows are refused before anything is signed.
/// @relation(CLI-006, scope=function)
#[test]
fn deployments_carry_their_activation_policy() {
    let d = dir("activation");
    ok(&d, &["key", "new", "root"]);
    fs::write(d.join("os.swu"), b"rootfs v2").unwrap();
    let deploy = |extra: &[&str], out: &str| {
        let mut args = vec![
            "deploy",
            "--key",
            "root.key",
            "--priority",
            "fleet",
            "--component",
            "os",
            "--version",
            "1",
            "--artifact",
            "@os.swu",
            "-o",
            out,
        ];
        args.extend_from_slice(extra);
        weft(&d, &args)
    };
    let signed = deploy(
        &["--window", "22:30-04:00", "--when-not-inhibited"],
        "gated.cose",
    );
    assert!(signed.status.success(), "{signed:?}");
    let out = ok(&d, &["check", "--anchor", "root.pub", "gated.cose"]);
    assert!(
        out.contains("activation: window 22:30-04:00 UTC or no inhibitor locks"),
        "{out}"
    );
    assert_eq!(out.matches("activation:").count(), 2, "{out}");

    let plain = deploy(&[], "plain.cose");
    assert!(plain.status.success());
    let out = ok(&d, &["check", "--anchor", "root.pub", "plain.cose"]);
    assert!(!out.contains("activation"), "{out}");

    for bad in ["02:00-02:00", "2:00-04:00", "24:00-01:00", "02:00"] {
        let refused = deploy(&["--window", bad], "bad.cose");
        assert!(!refused.status.success(), "{bad} accepted");
        assert!(!d.join("bad.cose").exists());
    }
}

/// A root key and a site key that may deploy and grant `hw:*`.
fn site_with_grants(d: &Path) {
    for k in ["root", "site"] {
        ok(d, &["key", "new", k]);
    }
    ok(
        d,
        &[
            "delegate",
            "--key",
            "root.key",
            "--to",
            "site.pub",
            "--priorities",
            "site",
            "--actions",
            "deploy",
            "--grantable",
            "hw:*",
            "-o",
            "del.cose",
        ],
    );
    fs::write(d.join("app.oci"), b"app v1").unwrap();
}

/// Signs a site deployment of `app/pump` into `out`.
fn deploy_app(d: &Path, extra: &[&str], out: &str) -> Output {
    let mut args = vec![
        "deploy",
        "--key",
        "site.key",
        "--priority",
        "site",
        "--component",
        "app/pump",
        "-o",
        out,
    ];
    args.extend_from_slice(extra);
    weft(d, &args)
}

/// A delegated key may grant only what its grantable patterns cover; grants show in the dry run
/// and malformed ones are refused before signing.
/// @relation(CLI-007, scope=function)
#[test]
fn grants_are_signed_shown_and_checked() {
    let d = dir("grants");
    site_with_grants(&d);
    let signed = deploy_app(
        &d,
        &[
            "--version",
            "1",
            "--artifact",
            "@app.oci",
            "--grant",
            "hw:adc.0",
        ],
        "ok.cose",
    );
    assert!(signed.status.success(), "{signed:?}");
    let out = ok(
        &d,
        &["check", "--anchor", "root.pub", "del.cose", "ok.cose"],
    );
    assert!(out.contains("grants: hw:adc.0"), "{out}");
    assert!(out.contains("install app/pump"), "{out}");

    // Not covered by the key's grantable patterns: the tool signs (it does not see the
    // delegation chain), and the dry run reports the document as unauthorized.
    let signed = deploy_app(
        &d,
        &[
            "--version",
            "1",
            "--artifact",
            "@app.oci",
            "--grant",
            "raw:cap=NET_ADMIN",
        ],
        "bad.cose",
    );
    assert!(signed.status.success());
    let out = weft(
        &d,
        &["check", "--anchor", "root.pub", "del.cose", "bad.cose"],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Unauthorized"),
        "{out:?}"
    );

    let refused = deploy_app(
        &d,
        &[
            "--version",
            "1",
            "--artifact",
            "@app.oci",
            "--grant",
            "hw:*x",
        ],
        "x.cose",
    );
    assert!(!refused.status.success());
}

/// An absent deployment removes an installed component, shown in the dry run; it cannot also
/// name an artifact.
/// @relation(CLI-007, scope=function)
#[test]
fn absent_deployments_show_as_removals() {
    let d = dir("absent");
    site_with_grants(&d);
    assert!(
        deploy_app(&d, &["--version", "2", "--absent"], "absent.cose")
            .status
            .success()
    );
    let artifact =
        weft_verifier::crypto::sha256(b"app v1")
            .iter()
            .fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
    let out = ok(
        &d,
        &[
            "check",
            "--anchor",
            "root.pub",
            "--installed",
            &format!("app/pump={artifact}"),
            "del.cose",
            "absent.cose",
        ],
    );
    assert!(out.contains("absent"), "{out}");
    assert!(out.contains("remove app/pump"), "{out}");
    let both = deploy_app(
        &d,
        &["--version", "3", "--absent", "--artifact", "@app.oci"],
        "y.cose",
    );
    assert!(!both.status.success());
}
