// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! Integration tests for the capability fetch + verify path.

mod common;

use common::{TempHome, make_signing_key, sample_capability, sign_capability};
use httpmock::MockServer;
use huitzo_launcher::capabilities;
use huitzo_launcher::errors::Error;

#[test]
fn fetch_returns_parsed_doc_on_happy_path() {
    let _home = TempHome::new();
    let root = make_signing_key();
    let mut doc = sample_capability(
        "test.example",
        "https://test.example/bundle.tar.zst",
        b"placeholder",
    );
    sign_capability(&mut doc, &root);

    let server = MockServer::start();
    let body = serde_json::to_string(&doc).unwrap();
    let mock = server.mock(|when, then| {
        when.method(httpmock::Method::GET)
            .path("/api/v1/capabilities");
        then.status(200)
            .header("content-type", "application/json")
            .body(&body);
    });

    let (fetched, raw) = capabilities::fetch(&server.url("")).unwrap();
    mock.assert();
    assert_eq!(fetched.deployment, "test.example");
    assert_eq!(fetched.sdk.version, "0.5.2");
    assert!(!raw.is_empty());
}

#[test]
fn fetch_and_verify_pins_on_first_use_then_validates() {
    let home = TempHome::new();
    let root = make_signing_key();
    let mut doc = sample_capability(
        "test.example",
        "https://test.example/bundle.tar.zst",
        b"placeholder",
    );
    sign_capability(&mut doc, &root);

    let server = MockServer::start();
    let body = serde_json::to_string(&doc).unwrap();
    server.mock(|when, then| {
        when.method(httpmock::Method::GET)
            .path("/api/v1/capabilities");
        then.status(200).body(&body);
    });

    let (fetched, pinned) =
        capabilities::fetch_and_verify(&server.url(""), "test.example").unwrap();
    assert_eq!(fetched.deployment, "test.example");
    assert_eq!(pinned.key.as_bytes(), root.verifying_key().as_bytes());

    drop(home);
}

#[test]
fn fetch_and_verify_rejects_swapped_root_key() {
    let home = TempHome::new();
    let original_root = make_signing_key();
    let attacker_root = make_signing_key();
    let mut doc = sample_capability(
        "test.example",
        "https://test.example/bundle.tar.zst",
        b"placeholder",
    );
    sign_capability(&mut doc, &original_root);

    let server = MockServer::start();
    let body = serde_json::to_string(&doc).unwrap();
    server.mock(|when, then| {
        when.method(httpmock::Method::GET)
            .path("/api/v1/capabilities");
        then.status(200).body(&body);
    });

    // Pin the legitimate root first.
    capabilities::fetch_and_verify(&server.url(""), "test.example").unwrap();

    // Now the deployment serves a doc signed by a different key + ships its
    // pubkey along with the doc. Trust must fail loudly.
    let mut malicious = doc.clone();
    sign_capability(&mut malicious, &attacker_root);
    let body = serde_json::to_string(&malicious).unwrap();
    let server2 = MockServer::start();
    server2.mock(|when, then| {
        when.method(httpmock::Method::GET)
            .path("/api/v1/capabilities");
        then.status(200).body(&body);
    });

    let err = capabilities::fetch_and_verify(&server2.url(""), "test.example").unwrap_err();
    assert!(matches!(err, Error::TrustViolation { .. }));

    drop(home);
}

#[test]
fn verify_rejects_tampered_body() {
    let _home = TempHome::new();
    let root = make_signing_key();
    let mut doc = sample_capability(
        "test.example",
        "https://test.example/bundle.tar.zst",
        b"placeholder",
    );
    sign_capability(&mut doc, &root);

    // Tamper after signing: bundle_sha256 is part of the canonical message.
    doc.sdk.bundle_sha256 = "00".repeat(32);

    let err = capabilities::verify(&doc, &root.verifying_key()).unwrap_err();
    assert!(matches!(err, Error::BundleVerify { .. }));
}

#[test]
fn canonical_signed_message_is_concatenation() {
    let mut doc = sample_capability(
        "test.example",
        "https://test.example/bundle.tar.zst",
        b"placeholder",
    );
    doc.sdk.bundle_sha256 = "abc123".to_string();
    doc.sdk.version = "1.2.3".to_string();
    doc.issued_at = "2026-05-23T20:00:00Z".to_string();
    let msg = capabilities::canonical_signed_message(&doc);
    assert_eq!(msg, b"abc1231.2.32026-05-23T20:00:00Z");
}

// ---- huitzo#2369: the pin moves only on a confirmed fingerprint ---------

use common::{iso_days_from_now, with_legacy_overlap};
use ed25519_dalek::SigningKey;
use huitzo_launcher::capabilities::CapabilityDoc;
use huitzo_launcher::keys;

const HOST: &str = "test.example";

/// Serve one JSON body at `/api/v1/capabilities`.
fn serve_body(body: String) -> MockServer {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(httpmock::Method::GET)
            .path("/api/v1/capabilities");
        then.status(200).body(&body);
    });
    server
}

fn serve(doc: &CapabilityDoc) -> MockServer {
    serve_body(serde_json::to_string(doc).unwrap())
}

fn doc_signed_by(root: &SigningKey) -> CapabilityDoc {
    let mut doc = sample_capability(HOST, "https://test.example/bundle.tar.zst", b"placeholder");
    sign_capability(&mut doc, root);
    doc
}

fn pinned_key() -> ed25519_dalek::VerifyingKey {
    keys::load_pinned(HOST).unwrap().unwrap().key
}

/// The huitzo#2369 attack, end to end. An on-path attacker holds the
/// deployment's old private key. 0.3.x needed two fetches and no user action:
/// a document signed by the old key carrying the attacker's successor,
/// attested by the old key, then a document signed by the successor, which
/// was promoted to the pin. Neither step may move the pin now.
#[test]
fn old_key_holder_cannot_move_the_pin_to_a_successor_of_their_choosing() {
    let _home = TempHome::new();
    let old = make_signing_key();
    let successor = make_signing_key();

    capabilities::fetch_and_verify(&serve(&doc_signed_by(&old)).url(""), HOST).unwrap();

    // Step 1: signed by the (stolen) old key, so it verifies under the pin;
    // the overlap trio and the served advisory URL ride along.
    let overlap = with_legacy_overlap(
        &doc_signed_by(&old),
        HOST,
        &old,
        &successor,
        &iso_days_from_now(30),
    );
    for _ in 0..2 {
        capabilities::fetch_and_verify(&serve_body(overlap.clone()).url(""), HOST).unwrap();
    }
    assert_eq!(pinned_key(), old.verifying_key());
    let sidecar = std::fs::read_to_string(huitzo_launcher::dirs::trust_meta_path(HOST)).unwrap();
    assert!(
        !sidecar.contains("rotation") && !sidecar.contains("next_"),
        "the offer was recorded: {sidecar}"
    );

    // Step 2: signed by the successor. A mismatch, not a promotion.
    let err = capabilities::fetch_and_verify(&serve(&doc_signed_by(&successor)).url(""), HOST)
        .unwrap_err();
    assert!(matches!(err, Error::TrustViolation { .. }), "{err:?}");
    assert_eq!(pinned_key(), old.verifying_key());
    // The refusal never shows the served advisory URL.
    assert!(!err.to_string().contains("attacker.example"), "{err}");
}

/// A doc carrying the overlap trio is still an ordinary document: it
/// verifies (or not) under the pin exactly as it would without the trio.
#[test]
fn overlap_fields_on_first_contact_pin_only_the_served_key() {
    let _home = TempHome::new();
    let root = make_signing_key();
    let successor = make_signing_key();
    let body = with_legacy_overlap(
        &doc_signed_by(&root),
        HOST,
        &root,
        &successor,
        &iso_days_from_now(30),
    );
    capabilities::fetch_and_verify(&serve_body(body).url(""), HOST).unwrap();
    assert_eq!(pinned_key(), root.verifying_key());
    let err = capabilities::fetch_and_verify(&serve(&doc_signed_by(&successor)).url(""), HOST)
        .unwrap_err();
    assert!(matches!(err, Error::TrustViolation { .. }));
}

/// Pin `old`, then have the deployment serve `new`: the blocked state.
fn rotated_deployment(old: &SigningKey, new: &SigningKey) -> MockServer {
    capabilities::fetch_and_verify(&serve(&doc_signed_by(old)).url(""), HOST).unwrap();
    serve(&doc_signed_by(new))
}

#[test]
fn rotate_without_a_fingerprint_is_refused_before_any_fetch() {
    let _home = TempHome::new();
    let old = make_signing_key();
    capabilities::fetch_and_verify(&serve(&doc_signed_by(&old)).url(""), HOST).unwrap();

    let server = MockServer::start();
    let body = serde_json::to_string(&doc_signed_by(&make_signing_key())).unwrap();
    let capabilities_mock = server.mock(|when, then| {
        when.method(httpmock::Method::GET)
            .path("/api/v1/capabilities");
        then.status(200).body(&body);
    });
    for empty in ["", "   "] {
        let err = capabilities::rotate_trust(&server.url(""), HOST, empty).unwrap_err();
        assert!(matches!(err, Error::FingerprintRequired), "{err:?}");
    }
    capabilities_mock.assert_calls(0);
    assert_eq!(pinned_key(), old.verifying_key());
}

/// The https-or-loopback rule holds for the request actually made: a
/// redirect from the checked URL is refused, never followed.
#[test]
fn rotate_follows_no_redirect() {
    let _home = TempHome::new();
    let old = make_signing_key();
    let new = make_signing_key();
    let target = rotated_deployment(&old, &new);
    let target_mock = target.mock(|when, then| {
        when.path("/elsewhere/api/v1/capabilities");
        then.status(200)
            .body(serde_json::to_string(&doc_signed_by(&new)).unwrap());
    });
    let redirector = MockServer::start();
    let location = target.url("/elsewhere/api/v1/capabilities");
    redirector.mock(|when, then| {
        when.path("/api/v1/capabilities");
        then.status(302).header("location", &location);
    });

    let err = capabilities::rotate_trust(
        &redirector.url(""),
        HOST,
        &keys::fingerprint(&new.verifying_key()),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Network(_)), "{err:?}");
    assert!(err.to_string().contains("302"), "{err}");
    target_mock.assert_calls(0);
    assert_eq!(pinned_key(), old.verifying_key());
}

#[test]
fn rotate_with_a_wrong_fingerprint_is_refused() {
    let _home = TempHome::new();
    let old = make_signing_key();
    let new = make_signing_key();
    let server = rotated_deployment(&old, &new);
    // The advisory named a key, but the deployment serves another one (an
    // on-path attacker's): refused, and the pin does not move.
    let advisory_key = make_signing_key().verifying_key();
    for wrong in [
        keys::fingerprint(&advisory_key),
        keys::fingerprint(&old.verifying_key()),
        "sha256:0000".to_string(),
    ] {
        let err = capabilities::rotate_trust(&server.url(""), HOST, &wrong).unwrap_err();
        assert!(matches!(err, Error::FingerprintMismatch { .. }), "{err:?}");
        assert!(
            !err.to_string()
                .contains(&keys::fingerprint(&new.verifying_key())),
            "the refusal repeats the served fingerprint: {err}"
        );
    }
    assert_eq!(pinned_key(), old.verifying_key());
}

#[test]
fn rotate_with_the_advisory_fingerprint_moves_the_pin() {
    let _home = TempHome::new();
    let old = make_signing_key();
    let new = make_signing_key();
    let server = rotated_deployment(&old, &new);
    let advisory = format!(
        "sha256:{}",
        common::sha256_hex(new.verifying_key().as_bytes())
    );

    let out = capabilities::rotate_trust(&server.url(""), HOST, &advisory).unwrap();
    assert_eq!(
        out,
        keys::RotateOutcome::Rotated {
            previous: Some(keys::fingerprint(&old.verifying_key()))
        }
    );
    assert_eq!(pinned_key(), new.verifying_key());
    // The deployment's documents verify again, and the old key is now the
    // mismatch.
    capabilities::fetch_and_verify(&server.url(""), HOST).unwrap();
    let err =
        capabilities::fetch_and_verify(&serve(&doc_signed_by(&old)).url(""), HOST).unwrap_err();
    assert!(matches!(err, Error::TrustViolation { .. }));
}

#[test]
fn rotate_refuses_a_key_the_server_cannot_sign_with() {
    let _home = TempHome::new();
    let old = make_signing_key();
    let new = make_signing_key();
    capabilities::fetch_and_verify(&serve(&doc_signed_by(&old)).url(""), HOST).unwrap();

    // Advertises `new` (matching the advisory) but is signed by someone
    // else: the server does not hold `new`'s private half.
    let mut doc = doc_signed_by(&make_signing_key());
    doc.public_key = base64_key(&new);
    let server = serve(&doc);
    let err = capabilities::rotate_trust(
        &server.url(""),
        HOST,
        &keys::fingerprint(&new.verifying_key()),
    )
    .unwrap_err();
    assert!(matches!(err, Error::TrustRotate(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains("not signed by the key it advertises"),
        "{err}"
    );
    assert_eq!(pinned_key(), old.verifying_key());
}

fn base64_key(key: &SigningKey) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
}
