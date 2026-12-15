// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! The `huitzo` binary in the state a deployment key rotation leaves it in
//! (huitzo#2369): a key is pinned, the deployment serves another one, and a
//! capability refresh is pending, so every ordinary command stops with a
//! trust mismatch (and never starts the CLI). From there
//! `--launcher-trust-rotate` must work on its own and only with the advisory
//! fingerprint, and `--launcher-update` must still run.
//!
//! Unix only: the trust files are named after `host:port`, which is not a
//! valid Windows file name for the loopback mock server, and the update test
//! relies on the Homebrew path check.
#![cfg(unix)]

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{make_signing_key, sample_capability, sha256_hex, sign_capability};
use ed25519_dalek::SigningKey;
use httpmock::MockServer;

const BIN: &str = env!("CARGO_BIN_EXE_huitzo");

struct Blocked {
    home: tempfile::TempDir,
    /// The deployment. Its capability mock's calls are counted.
    server: MockServer,
    capabilities_mock_id: usize,
    host: String,
    /// The deployment's base URL, path prefix included.
    base_url: String,
    old: SigningKey,
    new: SigningKey,
}

/// `old` pinned, the deployment serving `new`, a refresh pending.
fn blocked() -> Blocked {
    blocked_at("", true)
}

/// `old` pinned and the deployment at `<server><prefix>` serving `new`, with
/// a pending refresh marker naming it when `marker` is set.
fn blocked_at(prefix: &str, marker: bool) -> Blocked {
    let home = tempfile::tempdir().unwrap();
    let old = make_signing_key();
    let new = make_signing_key();
    let server = MockServer::start();
    // The SDK bundle lives on a closed port: the refresh that follows a
    // rotation then fails softly (network), which keeps these tests about the
    // pin rather than about bundle staging.
    let mut doc = sample_capability("test.example", "http://127.0.0.1:1/bundle", b"bundle");
    sign_capability(&mut doc, &new);
    let body = serde_json::to_string(&doc).unwrap();
    let capabilities_mock_id = server
        .mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("{prefix}/api/v1/capabilities"));
            then.status(200).body(&body);
        })
        .id;

    let api_url = server.url(prefix);
    let host = huitzo_launcher::keys::canonical_host(&api_url).unwrap();
    let trust = home.path().join("trust");
    std::fs::create_dir_all(&trust).unwrap();
    std::fs::write(
        trust.join(format!("{host}.pubkey")),
        old.verifying_key().as_bytes(),
    )
    .unwrap();
    std::fs::write(
        trust.join(format!("{host}.json")),
        format!(r#"{{"fingerprint":"x","first_seen":"2026-01-01T00:00:00Z","issuer":"{host}"}}"#),
    )
    .unwrap();
    if marker {
        std::fs::write(home.path().join(".needs-capability-refresh"), &api_url).unwrap();
    }
    Blocked {
        home,
        server,
        capabilities_mock_id,
        host,
        base_url: api_url,
        old,
        new,
    }
}

impl Blocked {
    fn run(&self, bin: &Path, args: &[&str]) -> Output {
        self.command(bin, args).output().unwrap()
    }

    fn command(&self, bin: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env("HUITZO_HOME", self.home.path())
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("HUITZO_SKIP_UPDATE_CHECK", "1")
            .env_remove("VIRTUAL_ENV")
            .env_remove("UV_PROJECT_ENVIRONMENT")
            .env_remove("HUITZO_LAUNCHER_FORCE")
            .current_dir(self.home.path());
        cmd
    }

    /// A launcher manifest that names the active deployment by host only,
    /// as the managed install writes it.
    fn write_manifest(&self) {
        let manifest = serde_json::json!({
            "schema_version": 3,
            "python_path": "",
            "python_version": "",
            "huitzo_version": "",
            "launcher_version": "",
            "last_update_check": 0,
            "pending_update": null,
            "created_at": 0,
            "active_deployment": self.host,
        });
        std::fs::write(self.home.path().join("manifest.json"), manifest.to_string()).unwrap();
    }

    fn record_url(&self, url: &str) {
        std::fs::write(self.home.path().join("active-deployment-url"), url).unwrap();
    }

    fn recorded_url(&self) -> Option<String> {
        std::fs::read_to_string(self.home.path().join("active-deployment-url")).ok()
    }

    fn remove_marker(&self) {
        std::fs::remove_file(self.home.path().join(".needs-capability-refresh")).unwrap();
    }

    fn pinned(&self) -> Vec<u8> {
        std::fs::read(
            self.home
                .path()
                .join("trust")
                .join(format!("{}.pubkey", self.host)),
        )
        .unwrap()
    }

    /// How many times the deployment's capability document was fetched.
    fn capability_fetches(&self) -> usize {
        httpmock::Mock::new(self.capabilities_mock_id, &self.server).calls()
    }

    fn new_fingerprint(&self) -> String {
        format!("sha256:{}", sha256_hex(self.new.verifying_key().as_bytes()))
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn rotate_without_a_fingerprint_is_refused_and_fetches_nothing() {
    let b = blocked();
    for args in [
        &["--launcher-trust-rotate"][..],
        &["--launcher-trust-rotate", "--fingerprint"][..],
        &["--launcher-trust-rotate", "--fingerprint="][..],
        // The 0.3.x advice, `huitzo ext --launcher-trust-rotate`, is refused
        // too rather than re-pinning unchecked.
        &["ext", "--launcher-trust-rotate"][..],
    ] {
        let out = b.run(Path::new(BIN), args);
        assert_eq!(out.status.code(), Some(64), "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("--fingerprint"), "{}", stderr(&out));
    }
    assert_eq!(b.capability_fetches(), 0);
    assert_eq!(b.pinned(), b.old.verifying_key().as_bytes());
}

#[test]
fn rotate_with_a_wrong_fingerprint_is_refused() {
    let b = blocked();
    let wrong = format!(
        "sha256:{}",
        sha256_hex(make_signing_key().verifying_key().as_bytes())
    );
    let out = b.run(
        Path::new(BIN),
        &["--launcher-trust-rotate", "--fingerprint", &wrong],
    );
    assert_eq!(out.status.code(), Some(77), "{}", stderr(&out));
    assert!(stderr(&out).contains("does not match"), "{}", stderr(&out));
    assert_eq!(b.pinned(), b.old.verifying_key().as_bytes());
}

#[test]
fn rotate_with_the_advisory_fingerprint_works_standalone() {
    let b = blocked();
    let fpr = b.new_fingerprint();
    let out = b.run(
        Path::new(BIN),
        &["--launcher-trust-rotate", &format!("--fingerprint={fpr}")],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("Pinned the confirmed key"), "{err}");
    assert!(!err.contains("Deployment trust mismatch"), "{err}");
    assert_eq!(b.pinned(), b.new.verifying_key().as_bytes());
}

#[test]
fn a_blocked_launcher_can_still_update_itself() {
    let b = blocked();
    // A Homebrew-installed launcher defers to `brew upgrade` without any
    // network call, which makes the ordering observable offline: the update
    // path must run before the pending refresh that would exit 77.
    let brew = b.home.path().join("homebrew").join("bin");
    std::fs::create_dir_all(&brew).unwrap();
    let bin = brew.join("huitzo");
    std::fs::copy(BIN, &bin).unwrap();

    let out = b.run(&bin, &["--launcher-update"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("Homebrew"), "{err}");
    assert!(!err.contains("Deployment trust mismatch"), "{err}");
    assert_eq!(b.pinned(), b.old.verifying_key().as_bytes());
}

/// Ruling item 4: an ordinary command from the blocked state stops with the
/// mismatch (exit 77) and never starts the CLI. The CLI here is a local
/// environment whose interpreter would leave a sentinel file if it ran.
#[test]
fn an_ordinary_command_from_the_blocked_state_exits_77_without_exec() {
    use std::os::unix::fs::PermissionsExt;
    let b = blocked();
    // Not `$HUITZO_HOME/venv`: that is the managed venv, which delegates.
    let venv = b.home.path().join("dev").join(".venv");
    let sentinel = b.home.path().join("cli-ran");
    let python = venv.join("bin").join("python");
    std::fs::create_dir_all(python.parent().unwrap()).unwrap();
    std::fs::write(
        &python,
        format!("#!/bin/sh\ntouch '{}'\n", sentinel.display()),
    )
    .unwrap();
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        "home = /usr/bin\nversion = 3.13.0\n",
    )
    .unwrap();
    let site = venv.join("lib").join("python3.13").join("site-packages");
    std::fs::create_dir_all(site.join("huitzo_cli")).unwrap();
    std::fs::create_dir_all(site.join("huitzo_cli-1.7.0.dist-info")).unwrap();

    let out = b
        .command(Path::new(BIN), &["ext", "list"])
        .env("VIRTUAL_ENV", &venv)
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(
        err.contains("using the local CLI"),
        "the local CLI was not selected, so this test proves nothing: {err}"
    );
    assert_eq!(out.status.code(), Some(77), "{err}");
    assert!(err.contains("Deployment trust mismatch"), "{err}");
    assert!(
        !sentinel.exists(),
        "the CLI was started from the blocked state"
    );
    assert_eq!(b.pinned(), b.old.verifying_key().as_bytes());
}

/// Ruling item 3: with no refresh pending, rotation targets the base URL the
/// launcher recorded for the deployment, path prefix included.
#[test]
fn marker_free_rotation_uses_the_recorded_url_with_its_path() {
    let b = blocked_at("/hub", false);
    b.record_url(&b.base_url);
    let fpr = b.new_fingerprint();
    let out = b.run(
        Path::new(BIN),
        &["--launcher-trust-rotate", "--fingerprint", &fpr],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(b.capability_fetches(), 1);
    assert_eq!(b.pinned(), b.new.verifying_key().as_bytes());
}

/// No recorded URL and no marker: refused, nothing fetched, and the host the
/// manifest names is not turned into a guessed URL.
#[test]
fn marker_free_rotation_without_a_recorded_url_is_refused() {
    let b = blocked_at("/hub", false);
    b.write_manifest();
    let fpr = b.new_fingerprint();
    let out = b.run(
        Path::new(BIN),
        &["--launcher-trust-rotate", "--fingerprint", &fpr],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(78), "{err}");
    assert!(err.contains("huitzo login"), "{err}");
    assert_eq!(b.capability_fetches(), 0);
    assert_eq!(b.pinned(), b.old.verifying_key().as_bytes());
}

/// Ruling round 2, item 2: on a local-CLI install there is no launcher
/// manifest. A verified refresh still records the deployment's base URL
/// (path prefix included, even when bundle staging then fails), and a later
/// marker-free rotation reaches the deployment through it.
#[test]
fn without_a_manifest_a_verified_refresh_records_the_url_for_marker_free_rotation() {
    let b = blocked_at("/hub", true);
    assert!(!b.home.path().join("manifest.json").exists());
    let fpr = b.new_fingerprint();
    let out = b.run(
        Path::new(BIN),
        &["--launcher-trust-rotate", "--fingerprint", &fpr],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // One fetch for the rotation, one for the refresh it unblocked.
    assert_eq!(b.capability_fetches(), 2);
    assert_eq!(b.recorded_url().as_deref(), Some(b.base_url.as_str()));
    assert!(!b.home.path().join("manifest.json").exists());

    // No refresh pending any more: the rotation finds the deployment, under
    // its /hub prefix, through the recorded URL alone.
    b.remove_marker();
    let out = b.run(
        Path::new(BIN),
        &["--launcher-trust-rotate", "--fingerprint", &fpr],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("nothing to rotate"), "{err}");
    assert_eq!(b.capability_fetches(), 3);
}
