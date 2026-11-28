// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! The `huitzo` binary in the state a deployment key rotation leaves it in
//! (huitzo#2369): a key is pinned, the deployment serves another one, and a
//! capability refresh is pending, so every ordinary command stops with a
//! trust mismatch. From there `--launcher-trust-rotate` must work on its own
//! and only with the advisory fingerprint, and `--launcher-update` must
//! still run.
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
    /// Kept alive for the life of the test: it is the deployment.
    _server: MockServer,
    capabilities_mock_id: usize,
    host: String,
    old: SigningKey,
    new: SigningKey,
}

/// `old` pinned, the deployment serving `new`, a refresh pending.
fn blocked() -> Blocked {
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
                .path("/api/v1/capabilities");
            then.status(200).body(&body);
        })
        .id;

    let api_url = server.url("");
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
    std::fs::write(home.path().join(".needs-capability-refresh"), &api_url).unwrap();
    Blocked {
        home,
        _server: server,
        capabilities_mock_id,
        host,
        old,
        new,
    }
}

impl Blocked {
    fn run(&self, bin: &Path, args: &[&str]) -> Output {
        Command::new(bin)
            .args(args)
            .env("HUITZO_HOME", self.home.path())
            .env("HUITZO_SKIP_UPDATE_CHECK", "1")
            .env_remove("VIRTUAL_ENV")
            .env_remove("UV_PROJECT_ENVIRONMENT")
            .current_dir(self.home.path())
            .output()
            .unwrap()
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
        httpmock::Mock::new(self.capabilities_mock_id, &self._server).calls()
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
