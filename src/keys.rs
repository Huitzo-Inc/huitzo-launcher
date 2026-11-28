// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! TOFU (Trust On First Use) deployment-key pinning.
//!
//! On the first capability fetch against a deployment, the launcher stores
//! the advertised Ed25519 public key under `~/.huitzo/trust/<host>.pubkey`
//! (raw 32 bytes) along with a JSON sidecar at `~/.huitzo/trust/<host>.json`
//! containing `{fingerprint, first_seen, issuer}`.
//!
//! On subsequent fetches the stored key is loaded and compared against the
//! advertised key. A mismatch is a `TrustViolation`: the launcher refuses
//! to install the bundle and stops.
//!
//! ## The pin moves only on the user's confirmation (huitzo#2369)
//!
//! Nothing a deployment serves can move the pin. In particular the launcher
//! accepts no "old key -> new key" statement signed with the pinned key: the
//! case that needs a rotation is the one where the pinned key's private half
//! is presumed stolen, and its holder can sign such a statement for a key of
//! their own. (Launchers up to 0.3.x honoured an overlap-window offer of
//! exactly that shape, `next_public_key` / `next_key_not_after` /
//! `next_key_attestation`, and promoted the offered key on its first use.
//! That intake is gone: the fields are ignored, and a `rotation` record an
//! older launcher left in the sidecar is dropped on the next write.)
//!
//! The one way to replace a pin is [`rotate_confirmed`], reached through
//! `huitzo --launcher-trust-rotate --fingerprint <value>`. The fingerprint
//! comes from the deployment's advisory, which reaches the user outside the
//! deployment (email, status page), and must name the key the deployment
//! serves. That out-of-band value is the only thing that authenticates the
//! new key. Accepted spellings are the CLI's (`huitzo ext trust-rotate`):
//! see [`fingerprint_matches`].
//!
//! ## Concurrency
//!
//! Trust files are read, decided on, and written without an inter-process
//! lock. Each file is written atomically under its own staging name, so a
//! race can only lose a whole write, never interleave one. `load_pinned`
//! treats the pubkey file as the authority and recomputes the sidecar's
//! fingerprint from it. A process killed mid-write may leave a
//! `<file>.<pid>.tmp` staging file behind; nothing ever reads those.

use std::fs;
use std::io::Write;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::dirs;
use crate::errors::Error;

/// Sidecar metadata persisted alongside the pinned raw-pubkey file.
///
/// Unknown fields are ignored on read, so a sidecar the CLI annotated (or an
/// older launcher's `rotation` record) still loads; the launcher writes only
/// these three.
#[derive(Debug, Serialize, Deserialize)]
pub struct TrustMetadata {
    /// Display fingerprint of the pinned key (see [`fingerprint`]).
    pub fingerprint: String,
    /// ISO-8601 UTC timestamp of first-seen.
    pub first_seen: String,
    /// Deployment / issuer host as advertised in the capability response.
    pub issuer: String,
}

/// A pinned key + its metadata, ready for verification.
#[derive(Debug)]
pub struct PinnedKey {
    #[allow(dead_code)] // Surfaced via tests + diagnostic output.
    pub host: String,
    pub key: VerifyingKey,
    pub metadata: TrustMetadata,
}

/// What a confirmed rotation did to the pin.
#[derive(Debug, PartialEq, Eq)]
pub enum RotateOutcome {
    /// The pin already held the confirmed key; nothing was written.
    AlreadyPinned,
    /// The pin now holds the confirmed key. `previous` is the display
    /// fingerprint of the key it replaced, or `None` when there was no pin.
    Rotated { previous: Option<String> },
}

/// Decode a base64-encoded Ed25519 public key (32 bytes) into a `VerifyingKey`.
pub fn decode_pubkey(b64: &str) -> Result<VerifyingKey, Error> {
    let raw = BASE64.decode(b64.trim()).map_err(|e| Error::BundleVerify {
        reason: format!("public key is not valid base64: {e}"),
    })?;
    if raw.len() != 32 {
        return Err(Error::BundleVerify {
            reason: format!("public key must be 32 bytes, got {}", raw.len()),
        });
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&raw);
    VerifyingKey::from_bytes(&buf).map_err(|e| Error::BundleVerify {
        reason: format!("public key is not a valid Ed25519 point: {e}"),
    })
}

/// Lower-case hex SHA-256 of the key's raw 32 bytes.
fn key_sha256_hex(key: &VerifyingKey) -> String {
    crate::bundle::sha256_hex(key.as_bytes())
}

/// Compute the human-facing fingerprint for a public key.
///
/// `SHA256:` followed by the first 32 hex characters of the SHA-256 of the
/// raw 32 bytes, split into groups of 7 (the last group holds 4): the same
/// display form the CLI prints (`huitzo_cli.signing.fingerprint`), so the
/// two never show one key two ways.
pub fn fingerprint(key: &VerifyingKey) -> String {
    let hex = key_sha256_hex(key);
    let short = &hex[..32];
    let groups: Vec<&str> = (0..short.len())
        .step_by(7)
        .map(|i| &short[i..(i + 7).min(short.len())])
        .collect();
    format!("SHA256:{}", groups.join(":"))
}

/// Every accepted spelling of `key`'s fingerprint, lower case.
///
/// The display form ([`fingerprint`]) and the full SHA-256 of the raw key,
/// bare or `sha256:`-prefixed: the set `huitzo ext trust-rotate` accepts
/// (`huitzo_cli.signing.key_fingerprints`).
pub fn key_fingerprints(key: &VerifyingKey) -> [String; 3] {
    let full = key_sha256_hex(key);
    [
        fingerprint(key).to_ascii_lowercase(),
        format!("sha256:{full}"),
        full,
    ]
}

/// Whether `expected` names `key` in any accepted spelling, ignoring case and
/// surrounding whitespace. An empty value never matches.
pub fn fingerprint_matches(key: &VerifyingKey, expected: &str) -> bool {
    let value = expected.trim().to_ascii_lowercase();
    !value.is_empty() && key_fingerprints(key).contains(&value)
}

/// Load the pinned key for `host`, if any.
///
/// Returns `None` if no `<host>.pubkey` file exists (= first-use case).
/// Returns an error only if the file is present but unreadable or
/// structurally invalid.
pub fn load_pinned(host: &str) -> Result<Option<PinnedKey>, Error> {
    let key_path = dirs::pinned_key_path(host);
    if !key_path.exists() {
        return Ok(None);
    }

    let raw = fs::read(&key_path).map_err(|e| {
        Error::Manifest(format!(
            "failed to read pinned key {}: {e}",
            key_path.display()
        ))
    })?;
    if raw.len() != 32 {
        return Err(Error::BundleVerify {
            reason: format!(
                "pinned key {} is corrupt: expected 32 bytes, got {}",
                key_path.display(),
                raw.len()
            ),
        });
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&raw);
    let key = VerifyingKey::from_bytes(&buf).map_err(|e| Error::BundleVerify {
        reason: format!(
            "pinned key {} is not a valid Ed25519 point: {e}",
            key_path.display()
        ),
    })?;

    let meta_path = dirs::trust_meta_path(host);
    let mut metadata: TrustMetadata = if meta_path.exists() {
        let s = fs::read_to_string(&meta_path)
            .map_err(|e| Error::Manifest(format!("failed to read trust metadata: {e}")))?;
        serde_json::from_str(&s).map_err(|e| {
            Error::Manifest(format!(
                "trust metadata at {} is corrupt: {e}",
                meta_path.display()
            ))
        })?
    } else {
        // Metadata sidecar was deleted; reconstruct what we can from the key.
        TrustMetadata {
            fingerprint: fingerprint(&key),
            first_seen: now_iso8601(),
            issuer: host.to_string(),
        }
    };
    // The pubkey file is the authority on which key is pinned; the sidecar
    // only annotates it. If the two ever disagree (a sidecar hand-edited, or
    // a write interrupted between the two files) the operator-facing
    // fingerprint must still describe the key that will actually be used.
    metadata.fingerprint = fingerprint(&key);

    Ok(Some(PinnedKey {
        host: host.to_string(),
        key,
        metadata,
    }))
}

/// Pin `key` for `host`, writing the raw pubkey + metadata sidecar atomically.
///
/// Existing trust files for the host are overwritten, so the only callers
/// are a TOFU first contact ([`pin_or_load`] with nothing pinned) and a
/// fingerprint-confirmed rotation ([`rotate_confirmed`]).
fn pin(host: &str, key: &VerifyingKey, first_seen: Option<String>) -> Result<PinnedKey, Error> {
    write_pinned_key(host, key)?;

    let metadata = TrustMetadata {
        fingerprint: fingerprint(key),
        first_seen: first_seen.unwrap_or_else(now_iso8601),
        issuer: host.to_string(),
    };
    write_metadata(host, &metadata)?;

    Ok(PinnedKey {
        host: host.to_string(),
        key: *key,
        metadata,
    })
}

/// Persist the raw 32-byte pinned key for `host`, atomically and mode-0600.
fn write_pinned_key(host: &str, key: &VerifyingKey) -> Result<(), Error> {
    ensure_trust_dir()?;
    let key_path = dirs::pinned_key_path(host);
    write_atomic(&key_path, key.as_bytes())?;
    restrict_permissions(&key_path)
}

/// Persist the trust sidecar for `host`, atomically and mode-0600.
fn write_metadata(host: &str, metadata: &TrustMetadata) -> Result<(), Error> {
    ensure_trust_dir()?;
    let meta_path = dirs::trust_meta_path(host);
    let meta_json = serde_json::to_vec_pretty(metadata)
        .map_err(|e| Error::Manifest(format!("failed to serialize trust metadata: {e}")))?;
    write_atomic(&meta_path, &meta_json)?;
    restrict_permissions(&meta_path)
}

fn ensure_trust_dir() -> Result<(), Error> {
    let trust_dir = dirs::trust_dir();
    fs::create_dir_all(&trust_dir).map_err(|e| {
        Error::Manifest(format!(
            "failed to create trust dir {}: {e}",
            trust_dir.display()
        ))
    })
}

/// Choose the key a capability document is allowed to be verified under.
///
/// * No key stored for `host` → TOFU first-use pin of `advertised`.
/// * `advertised` equals the pinned key → return it.
/// * Otherwise → `TrustViolation`. Nothing here, and nothing in the
///   document, can move an existing pin; see [`rotate_confirmed`].
pub fn pin_or_load(host: &str, advertised: &VerifyingKey) -> Result<PinnedKey, Error> {
    let Some(existing) = load_pinned(host)? else {
        eprintln!("Pinning new signing key for {host}");
        let pinned = pin(host, advertised, None)?;
        eprintln!("  fingerprint: {}", pinned.metadata.fingerprint);
        return Ok(pinned);
    };

    if existing.key.as_bytes() == advertised.as_bytes() {
        return Ok(existing);
    }

    Err(Error::TrustViolation {
        host: host.to_string(),
        stored: existing.metadata.fingerprint,
    })
}

/// Replace `host`'s pin with `advertised`, but only if `expected` (the
/// fingerprint the user copied from the deployment's advisory) names it.
///
/// A missing or mismatched fingerprint is refused before anything is
/// written. The caller is responsible for having established that the
/// deployment holds `advertised`'s private half (a document self-signed by
/// it, `capabilities::fetch_rotation_candidate`); the fingerprint decides
/// whether it is the *right* key. The mismatch error does not repeat the
/// advertised fingerprint, so a user cannot copy it from the refusal.
pub fn rotate_confirmed(
    host: &str,
    advertised: &VerifyingKey,
    expected: &str,
) -> Result<RotateOutcome, Error> {
    if expected.trim().is_empty() {
        return Err(Error::FingerprintRequired);
    }
    if !fingerprint_matches(advertised, expected) {
        return Err(Error::FingerprintMismatch {
            host: host.to_string(),
        });
    }
    let existing = load_pinned(host)?;
    if let Some(existing) = &existing
        && existing.key.as_bytes() == advertised.as_bytes()
    {
        return Ok(RotateOutcome::AlreadyPinned);
    }
    // first_seen describes the trust relationship with the deployment, not
    // the key, so it survives the rotation.
    let (previous, first_seen) = match existing {
        Some(e) => (Some(e.metadata.fingerprint), Some(e.metadata.first_seen)),
        None => (None, None),
    };
    pin(host, advertised, first_seen)?;
    Ok(RotateOutcome::Rotated { previous })
}

/// Extract the canonical host (`example.com` or `example.com:8443`) from a
/// deployment URL. Used to scope trust artefacts on disk.
pub fn canonical_host(api_url: &str) -> Result<String, Error> {
    let parsed = url::Url::parse(api_url)
        .map_err(|e| Error::Manifest(format!("invalid deployment URL '{api_url}': {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::Manifest(format!("deployment URL '{api_url}' has no host")))?;
    let needs_port = match (parsed.scheme(), parsed.port()) {
        ("https", Some(443)) | ("http", Some(80)) => false,
        (_, Some(_)) => true,
        (_, None) => false,
    };
    if needs_port {
        if let Some(port) = parsed.port() {
            return Ok(format!("{host}:{port}"));
        }
    }
    Ok(host.to_string())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    // The staging name APPENDS `.<pid>.tmp` rather than replacing the
    // extension. `with_extension("tmp")` would map both `<host>.pubkey` and
    // `<host>.json` onto the same `<host>.tmp`, so the two writes for one
    // host could clobber each other's staging file; the pid additionally
    // keeps concurrent launcher processes off each other's. The error path
    // below unlinks the staging file, but a process killed outright leaves
    // one behind — inert, since nothing ever reads `.tmp`.
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        Error::Manifest(format!("trust path {} has no file name", path.display()))
    })?;
    let tmp = path.with_file_name(format!("{name}.{}.tmp", std::process::id()));

    let result = (|| -> Result<(), Error> {
        let mut file = fs::File::create(&tmp)
            .map_err(|e| Error::Manifest(format!("failed to create {}: {e}", tmp.display())))?;
        file.write_all(bytes)
            .map_err(|e| Error::Manifest(format!("failed to write {}: {e}", tmp.display())))?;
        file.sync_all().ok();
        drop(file);
        fs::rename(&tmp, path).map_err(|e| {
            Error::Manifest(format!(
                "failed to rename {} → {}: {e}",
                tmp.display(),
                path.display()
            ))
        })
    })();
    if result.is_err() {
        // Never leave a half-written staging file behind.
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms)
        .map_err(|e| Error::Manifest(format!("failed to chmod {}: {e}", path.display())))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<(), Error> {
    // Best-effort: no POSIX permissions on non-Unix. The trust file is
    // still scoped to the user's home, which is the primary boundary.
    Ok(())
}

/// Current time as Unix seconds, or 0 if the system clock predates the
/// epoch.
fn now_unix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn now_iso8601() -> String {
    // Avoid pulling in chrono just for one timestamp; format the Unix
    // epoch seconds into a minimal "YYYY-MM-DDTHH:MM:SSZ" string via the
    // shared seconds-to-date trick. For trust-file metadata exactness
    // matters less than monotonic ordering, so we accept ~1 s of skew.
    format_unix_iso8601(now_unix())
}

/// Format Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (no leap-second handling).
fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let time_of_day = secs % 86400;
    let hour = (time_of_day / 3600) as u32;
    let minute = ((time_of_day % 3600) / 60) as u32;
    let second = (time_of_day % 60) as u32;

    // Civil-from-days algorithm (Howard Hinnant), epoch = 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;
    use std::sync::Mutex;
    use tempfile::TempDir;

    // HUITZO_HOME is process-global; serialize tests that mutate it so
    // parallel runners don't stomp on each other's tempdirs.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct HomeGuard {
        _dir: TempDir,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            unsafe { std::env::remove_var("HUITZO_HOME") };
        }
    }

    fn temp_home() -> HomeGuard {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("HUITZO_HOME", dir.path()) };
        HomeGuard {
            _dir: dir,
            _lock: lock,
        }
    }

    fn make_key() -> VerifyingKey {
        SigningKey::generate(&mut OsRng).verifying_key()
    }

    #[test]
    fn fingerprint_uses_the_cli_display_form() {
        let key = make_key();
        let fp = fingerprint(&key);
        let groups: Vec<&str> = fp.strip_prefix("SHA256:").unwrap().split(':').collect();
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            [7, 7, 7, 7, 4]
        );
        // The groups are the first 32 hex chars of the full digest.
        assert_eq!(groups.concat(), key_sha256_hex(&key)[..32]);
    }

    #[test]
    fn fingerprint_matches_every_cli_spelling_and_nothing_else() {
        let key = make_key();
        let full = key_sha256_hex(&key);
        for good in [
            fingerprint(&key),
            fingerprint(&key).to_lowercase(),
            format!("sha256:{full}"),
            format!("SHA256:{}", full.to_uppercase()),
            full.clone(),
            format!("  {full}\n"),
        ] {
            assert!(fingerprint_matches(&key, &good), "{good:?} must match");
        }
        let other = make_key();
        for bad in [
            String::new(),
            "   ".to_string(),
            fingerprint(&other),
            key_sha256_hex(&other),
            full[..32].to_string(),
            format!("sha256:{}", &full[..63]),
        ] {
            assert!(!fingerprint_matches(&key, &bad), "{bad:?} must not match");
        }
    }

    #[test]
    fn decode_pubkey_rejects_wrong_length() {
        let bad = BASE64.encode(b"short");
        assert!(decode_pubkey(&bad).is_err());
    }

    #[test]
    fn pin_or_load_first_use_writes_files() {
        let _home = temp_home();
        let key = make_key();
        let pinned = pin_or_load("test.example", &key).unwrap();
        assert_eq!(pinned.metadata.issuer, "test.example");
        assert!(dirs::pinned_key_path("test.example").exists());
        assert!(dirs::trust_meta_path("test.example").exists());
    }

    #[test]
    fn pin_or_load_returns_existing_on_match() {
        let _home = temp_home();
        let key = make_key();
        let first = pin_or_load("test.example", &key).unwrap();
        let second = pin_or_load("test.example", &key).unwrap();
        assert_eq!(first.metadata.first_seen, second.metadata.first_seen);
    }

    #[test]
    fn pin_or_load_rejects_mismatch() {
        let _home = temp_home();
        let original = make_key();
        pin_or_load("test.example", &original).unwrap();
        let served = make_key();
        let err = pin_or_load("test.example", &served).unwrap_err();
        assert!(matches!(err, Error::TrustViolation { .. }));
        // The mismatch shows no spelling of the served key that
        // `--fingerprint` would accept, so it cannot be pasted back in.
        let msg = err.to_string();
        for spelling in key_fingerprints(&served) {
            assert!(!msg.to_lowercase().contains(&spelling), "{msg}");
        }
        for line in msg.lines() {
            for token in line.split_whitespace() {
                assert!(!fingerprint_matches(&served, token), "{line}");
            }
        }
        assert_eq!(
            load_pinned("test.example").unwrap().unwrap().key,
            original,
            "a mismatch must not touch the pin"
        );
    }

    #[test]
    fn rotate_confirmed_requires_a_fingerprint() {
        let _home = temp_home();
        let original = make_key();
        pin_or_load("test.example", &original).unwrap();
        let new_key = make_key();
        for empty in ["", "  "] {
            let err = rotate_confirmed("test.example", &new_key, empty).unwrap_err();
            assert!(matches!(err, Error::FingerprintRequired), "{err:?}");
        }
        assert_eq!(load_pinned("test.example").unwrap().unwrap().key, original);
    }

    #[test]
    fn rotate_confirmed_refuses_a_wrong_fingerprint() {
        let _home = temp_home();
        let original = make_key();
        pin_or_load("test.example", &original).unwrap();
        let served = make_key();
        // The fingerprint the user was given names some other key.
        let err = rotate_confirmed("test.example", &served, &fingerprint(&make_key())).unwrap_err();
        assert!(matches!(err, Error::FingerprintMismatch { .. }), "{err:?}");
        // Neither the served key's fingerprint nor the stored one is echoed.
        let msg = err.to_string();
        assert!(!msg.contains(&fingerprint(&served)), "{msg}");
        assert_eq!(load_pinned("test.example").unwrap().unwrap().key, original);
    }

    #[test]
    fn rotate_confirmed_moves_the_pin_and_keeps_first_seen() {
        let _home = temp_home();
        let original = make_key();
        let first_seen = pin_or_load("test.example", &original)
            .unwrap()
            .metadata
            .first_seen;
        let new_key = make_key();
        let out = rotate_confirmed(
            "test.example",
            &new_key,
            &format!("sha256:{}", key_sha256_hex(&new_key)),
        )
        .unwrap();
        assert_eq!(
            out,
            RotateOutcome::Rotated {
                previous: Some(fingerprint(&original))
            }
        );
        let loaded = load_pinned("test.example").unwrap().unwrap();
        assert_eq!(loaded.key, new_key);
        assert_eq!(loaded.metadata.first_seen, first_seen);
        // The old key is now the mismatch.
        assert!(matches!(
            pin_or_load("test.example", &original).unwrap_err(),
            Error::TrustViolation { .. }
        ));
        // And confirming the same key again writes nothing.
        assert_eq!(
            rotate_confirmed("test.example", &new_key, &fingerprint(&new_key)).unwrap(),
            RotateOutcome::AlreadyPinned
        );
    }

    #[test]
    fn rotate_confirmed_with_no_pin_creates_it() {
        let _home = temp_home();
        let key = make_key();
        let out = rotate_confirmed("test.example", &key, &fingerprint(&key)).unwrap();
        assert_eq!(out, RotateOutcome::Rotated { previous: None });
        assert_eq!(load_pinned("test.example").unwrap().unwrap().key, key);
    }

    #[test]
    fn canonical_host_strips_default_ports() {
        assert_eq!(canonical_host("https://huitzo.ai").unwrap(), "huitzo.ai");
        assert_eq!(
            canonical_host("https://huitzo.ai:443").unwrap(),
            "huitzo.ai"
        );
        assert_eq!(
            canonical_host("https://staging.huitzo.ai:8443").unwrap(),
            "staging.huitzo.ai:8443"
        );
    }

    #[test]
    fn format_unix_iso8601_handles_epoch() {
        assert_eq!(format_unix_iso8601(0), "1970-01-01T00:00:00Z");
        // 2026-05-23T00:00:00Z is 1_779_926_400 unix seconds.
        let s = format_unix_iso8601(1_779_926_400);
        assert!(s.starts_with("2026-"));
    }

    #[test]
    fn write_atomic_stages_each_trust_file_under_its_own_name() {
        let _home = temp_home();
        let host = "test.example";
        let key = make_key();
        pin_or_load(host, &key).unwrap();

        // `with_extension("tmp")` would map <host>.pubkey and <host>.json
        // onto one staging path; they must not collide.
        let name = |p: &std::path::Path| p.file_name().unwrap().to_str().unwrap().to_string();
        let pid = std::process::id();
        let key_tmp = format!("{}.{pid}.tmp", name(&dirs::pinned_key_path(host)));
        let meta_tmp = format!("{}.{pid}.tmp", name(&dirs::trust_meta_path(host)));
        assert_ne!(key_tmp, meta_tmp);

        // And nothing is left behind after a successful write.
        let leftovers: Vec<_> = fs::read_dir(dirs::trust_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "stray staging files: {leftovers:?}");
    }

    #[test]
    fn load_pinned_fingerprint_follows_the_pubkey_file_not_the_sidecar() {
        let _home = temp_home();
        let key = make_key();
        let host = "test.example";
        pin_or_load(host, &key).unwrap();

        // Hand-edit the sidecar to claim a different key.
        let mut metadata = load_pinned(host).unwrap().unwrap().metadata;
        metadata.fingerprint = fingerprint(&make_key());
        write_metadata(host, &metadata).unwrap();

        let loaded = load_pinned(host).unwrap().unwrap();
        assert_eq!(loaded.metadata.fingerprint, fingerprint(&key));
    }

    #[test]
    fn a_legacy_rotation_record_in_the_sidecar_admits_nothing() {
        let _home = temp_home();
        let host = "test.example";
        let key = make_key();
        let successor = make_key();
        pin_or_load(host, &key).unwrap();

        // The exact shape a 0.3.x launcher wrote for a live overlap window.
        let legacy = serde_json::json!({
            "fingerprint": fingerprint(&key),
            "first_seen": "2026-01-01T00:00:00Z",
            "issuer": host,
            "rotation": {
                "next_fingerprint": fingerprint(&successor),
                "next_public_key": BASE64.encode(successor.as_bytes()),
                "not_after": "2999-01-01T00:00:00Z",
                "accepted_at": "2026-01-01T00:00:00Z",
                "attested_by": BASE64.encode(key.as_bytes()),
                "notice_shown": true
            }
        });
        fs::write(dirs::trust_meta_path(host), legacy.to_string()).unwrap();

        let loaded = load_pinned(host).unwrap().unwrap();
        assert_eq!(loaded.metadata.first_seen, "2026-01-01T00:00:00Z");
        pin_or_load(host, &key).unwrap();
        let err = pin_or_load(host, &successor).unwrap_err();
        assert!(matches!(err, Error::TrustViolation { .. }));
        assert_eq!(load_pinned(host).unwrap().unwrap().key, key);
    }
}
