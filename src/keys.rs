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
//! Several launcher processes may resolve trust for one host at once. Two
//! rules keep an unconfirmed key from ever replacing a pin:
//!
//! * **First use never overwrites.** A TOFU pin is created link-if-absent:
//!   the key is staged under a private name and hard-linked into place,
//!   which fails if any pin already exists. A process that lost the race
//!   reloads the pin and compares: the same key is fine, a different one is
//!   a `TrustViolation`. So a TOFU writer that checked "no pin" and then
//!   stalled cannot clobber a pin a confirmed rotation wrote meanwhile.
//! * **Rotation is a compare-and-swap.** [`rotate_confirmed`] remembers the
//!   pin it read, then takes the host's trust lock (an OS lock on
//!   `<host>.lock`, see [`RotationLock`]), re-reads the pin, and replaces it
//!   only if it is still that pin. Otherwise it refuses and asks for the command again.
//!   Under the lock the only other writer is a first-use TOFU, which cannot
//!   replace an existing pin and writes its sidecar under the same lock,
//!   only while the pin is still its key.
//!
//! Every file is written whole under its own staging name, so a race can
//! only lose a whole write, never interleave one. `load_pinned` treats the
//! pubkey file as the authority and recomputes the sidecar's fingerprint
//! from it. A process killed mid-write may leave a `<file>.<pid>.<n>.tmp`
//! staging file behind; nothing ever reads those. It never leaves a held
//! lock behind: the OS releases the lock when the process ends.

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

/// Create `host`'s pin for `key` only if no pin exists (link-if-absent).
///
/// `Ok(true)`: this call created the pin. `Ok(false)`: a pin already
/// existed and nothing was written. Either way the caller reloads the pin
/// and decides against what is actually there.
///
/// The sidecar is written under the host's rotation lock, and only while
/// the pin still holds `key`, so a rotation that replaced the pin right
/// after the link keeps its own sidecar. `lock_held` is set by a caller
/// that already holds that lock ([`rotate_confirmed`]). Without the lock
/// (another rotation is stuck) the sidecar is skipped: it only annotates
/// the pin, and `load_pinned` reconstructs what it needs.
fn create_pin_if_absent(
    host: &str,
    key: &VerifyingKey,
    lock_held: bool,
    after_link: impl FnOnce(),
) -> Result<bool, Error> {
    ensure_trust_dir()?;
    if !create_new_atomic(&dirs::pinned_key_path(host), key.as_bytes())? {
        return Ok(false);
    }
    after_link();
    let _lock = if lock_held {
        None
    } else {
        match RotationLock::acquire(host) {
            Ok(lock) => Some(lock),
            Err(_) => return Ok(true),
        }
    };
    if load_pinned(host)?.is_some_and(|p| p.key == *key) {
        write_pin_metadata(host, key, None)?;
    }
    Ok(true)
}

/// Write the sidecar describing `key` as `host`'s pin.
fn write_pin_metadata(
    host: &str,
    key: &VerifyingKey,
    first_seen: Option<String>,
) -> Result<TrustMetadata, Error> {
    let metadata = TrustMetadata {
        fingerprint: fingerprint(key),
        first_seen: first_seen.unwrap_or_else(now_iso8601),
        issuer: host.to_string(),
    };
    write_metadata(host, &metadata)?;
    Ok(metadata)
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

/// Create the trust directory if needed. On unix it is kept at 0700: it
/// holds the pins and the trust lock, which no other user should be able to
/// open (a readable lock file is one another user could hold).
fn ensure_trust_dir() -> Result<(), Error> {
    let trust_dir = dirs::trust_dir();
    fs::create_dir_all(&trust_dir).map_err(|e| {
        Error::Manifest(format!(
            "failed to create trust dir {}: {e}",
            trust_dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&trust_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            Error::Manifest(format!("failed to chmod {}: {e}", trust_dir.display()))
        })?;
    }
    Ok(())
}

/// Choose the key a capability document is allowed to be verified under.
///
/// * No key stored for `host` → TOFU first-use pin of `advertised`.
/// * `advertised` equals the pinned key → return it.
/// * Otherwise → `TrustViolation`. Nothing here, and nothing in the
///   document, can move an existing pin; see [`rotate_confirmed`].
pub fn pin_or_load(host: &str, advertised: &VerifyingKey) -> Result<PinnedKey, Error> {
    pin_or_load_with(host, advertised, || {}, || {})
}

/// [`pin_or_load`], with `before_first_write` run between the "no pin yet"
/// check and the first-use write: the window a concurrent writer can use.
/// Tests drive it to interleave a rotation there deterministically.
///
/// `after_link` runs between this process creating the pin and writing its
/// sidecar, the window in which a rotation can replace the new pin.
fn pin_or_load_with(
    host: &str,
    advertised: &VerifyingKey,
    before_first_write: impl FnOnce(),
    after_link: impl FnOnce(),
) -> Result<PinnedKey, Error> {
    let existing = match load_pinned(host)? {
        Some(existing) => existing,
        None => {
            before_first_write();
            let created = create_pin_if_absent(host, advertised, false, after_link)?;
            // Won or lost, decide against the pin that is actually there: a
            // rotation may have replaced the one this process just created.
            let now = load_pinned(host)?.ok_or_else(|| {
                Error::Manifest(format!("the pin for {host} disappeared while pinning"))
            })?;
            if created && now.key == *advertised {
                eprintln!("Pinning new signing key for {host}");
                eprintln!("  fingerprint: {}", now.metadata.fingerprint);
            }
            now
        }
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
    rotate_confirmed_with(host, advertised, expected, || {})
}

/// [`rotate_confirmed`], with `before_swap` run between reading the pin and
/// the compare-and-swap that replaces it. Tests drive it to interleave a
/// concurrent writer deterministically.
fn rotate_confirmed_with(
    host: &str,
    advertised: &VerifyingKey,
    expected: &str,
    before_swap: impl FnOnce(),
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
    let (read_key, previous, first_seen) = match existing {
        Some(e) => (
            Some(e.key),
            Some(e.metadata.fingerprint),
            Some(e.metadata.first_seen),
        ),
        None => (None, None, None),
    };
    before_swap();

    let _lock = RotationLock::acquire(host)?;
    let changed = || {
        Error::TrustRotate(format!(
            "the pinned key for {host} changed while rotating; nothing was replaced. \
             Run the same command again."
        ))
    };
    match read_key {
        None => {
            if !create_pin_if_absent(host, advertised, true, || {})? {
                // A first-use pin appeared since the read. Unconfirmed or
                // not, it is not the pin the user's confirmation was made
                // against, so it is not replaced here.
                return match load_pinned(host)? {
                    Some(now) if now.key == *advertised => Ok(RotateOutcome::AlreadyPinned),
                    _ => Err(changed()),
                };
            }
        }
        Some(read_key) => {
            let current = load_pinned(host)?.map(|p| p.key);
            if current != Some(read_key) {
                return Err(changed());
            }
            ensure_trust_dir()?;
            let key_path = dirs::pinned_key_path(host);
            write_atomic(&key_path, advertised.as_bytes())?;
            write_pin_metadata(host, advertised, first_seen)?;
        }
    }
    Ok(RotateOutcome::Rotated { previous })
}

/// The per-host trust lock: an exclusive OS lock (`flock` / `LockFileEx`)
/// held on an open handle to `<host>.lock` in the trust directory.
///
/// The file itself is never deleted, so releasing the lock is just closing
/// the handle: no path-based check-then-delete, nothing a release can do to
/// a lock another process holds. The OS drops the lock when the owning
/// process ends, so a killed launcher leaves no stale lock behind.
struct RotationLock {
    _file: fs::File,
}

impl RotationLock {
    /// How long to wait for another holder of the same host's lock.
    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    fn acquire(host: &str) -> Result<Self, Error> {
        Self::acquire_with(host, |_| {})
    }

    /// [`Self::acquire`], with `before_first_lock` run once between opening
    /// the lock file and the first lock attempt. Tests use it to replace the
    /// file under the open handle.
    fn acquire_with(host: &str, before_first_lock: impl FnOnce(&Path)) -> Result<Self, Error> {
        ensure_trust_dir()?;
        let path = dirs::trust_dir().join(format!("{host}.lock"));
        let open = || {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options
                .open(&path)
                .map_err(|e| Error::Manifest(format!("failed to open {}: {e}", path.display())))
        };
        let mut file = open()?;
        before_first_lock(&path);
        let deadline = std::time::Instant::now() + Self::WAIT;
        loop {
            match file.try_lock() {
                // The lock is on the inode this handle opened. If the path no
                // longer names that inode (the file was unlinked, and maybe
                // recreated, between the open and the lock), holding it
                // excludes nobody: drop it and retry on what the path names
                // now, within the same deadline.
                Ok(()) if !still_named_by(&file, &path) => file = open()?,
                Ok(()) => return Ok(Self { _file: file }),
                Err(fs::TryLockError::WouldBlock) => {}
                Err(fs::TryLockError::Error(e)) => {
                    return Err(Error::Manifest(format!(
                        "failed to lock {}: {e}",
                        path.display()
                    )));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(Error::TrustRotate(format!(
                    "another launcher process is changing the pin for {host} \
                     (it holds the lock on {}); run the command again once it \
                     has finished",
                    path.display()
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

/// Whether `path` still names the file `file` has open (unix: same device
/// and inode). Elsewhere this is always true: Windows keeps an open file's
/// name reserved until its last handle closes, so the name cannot be taken
/// by a new file while a launcher holds the lock.
fn still_named_by(file: &fs::File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (file.metadata(), fs::metadata(path)) {
            (Ok(held), Ok(named)) => held.dev() == named.dev() && held.ino() == named.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
        true
    }
}

/// Record `api_url` as the base URL of the deployment whose capability
/// document just verified under its pin (scheme, host, port and path, as
/// configured). Written atomically; independent of the launcher manifest,
/// which a local-CLI install never creates.
pub fn record_deployment_url(api_url: &str) -> Result<(), Error> {
    let path = dirs::active_deployment_url_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| Error::Manifest(format!("failed to create {}: {e}", parent.display())))?;
    }
    write_atomic(&path, api_url.trim().as_bytes())
}

/// The base URL [`record_deployment_url`] last recorded, if any.
pub fn recorded_deployment_url() -> Option<String> {
    let raw = fs::read_to_string(dirs::active_deployment_url_path()).ok()?;
    let url = raw.trim();
    (!url.is_empty()).then(|| url.to_string())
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
    if needs_port && let Some(port) = parsed.port() {
        return Ok(format!("{host}:{port}"));
    }
    Ok(host.to_string())
}

/// Write `bytes` to a fresh, private staging file next to `path` and
/// return its name. Mode 0600 is set before the content is written.
///
/// The staging name APPENDS `.<pid>.<n>.tmp` rather than replacing the
/// extension: `with_extension("tmp")` would map both `<host>.pubkey` and
/// `<host>.json` onto one `<host>.tmp`. The pid keeps concurrent launcher
/// processes apart and the counter keeps writes within one process apart.
/// On error the staging file is removed; a process killed outright leaves
/// one behind, inert, since nothing ever reads `.tmp`.
fn stage(path: &Path, bytes: &[u8]) -> Result<std::path::PathBuf, Error> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        Error::Manifest(format!("trust path {} has no file name", path.display()))
    })?;
    let tmp = path.with_file_name(format!(
        "{name}.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<(), Error> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| Error::Manifest(format!("failed to create {}: {e}", tmp.display())))?;
        restrict_permissions(&tmp)?;
        file.write_all(bytes)
            .map_err(|e| Error::Manifest(format!("failed to write {}: {e}", tmp.display())))?;
        file.sync_all().ok();
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

/// Replace `path` with `bytes` atomically (stage, then rename over).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let tmp = stage(path, bytes)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        Error::Manifest(format!(
            "failed to rename {} → {}: {e}",
            tmp.display(),
            path.display()
        ))
    })
}

/// Create `path` holding `bytes` only if it does not exist.
///
/// The content is staged, then hard-linked into place: the link fails if
/// `path` exists, so this never replaces a file, and a reader never sees a
/// partial one. `Ok(false)` means `path` already existed.
///
/// Only when the filesystem refuses hard links (unsupported or not
/// permitted, as on FAT) does it fall back to an exclusive create of `path`
/// itself. That still never replaces a file, but a concurrent reader can
/// briefly see it empty and fail closed as "corrupt"; a failed write removes
/// the file again. Any other link error is returned.
fn create_new_atomic(path: &Path, bytes: &[u8]) -> Result<bool, Error> {
    let tmp = stage(path, bytes)?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let mut file = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
                Err(e) => {
                    return Err(Error::Manifest(format!(
                        "failed to create {}: {e}",
                        path.display()
                    )));
                }
            };
            let written = restrict_permissions(path).and_then(|()| {
                file.write_all(bytes).map_err(|e| {
                    Error::Manifest(format!("failed to write {}: {e}", path.display()))
                })
            });
            if let Err(e) = written {
                drop(file);
                let _ = fs::remove_file(path);
                return Err(e);
            }
            file.sync_all().ok();
            Ok(true)
        }
        Err(e) => Err(Error::Manifest(format!(
            "failed to link {}: {e}",
            path.display()
        ))),
    }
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
        // onto one staging path; they must not collide, and two writes of
        // one file must not share a staging name either.
        let a = stage(&dirs::pinned_key_path(host), b"a").unwrap();
        let b = stage(&dirs::trust_meta_path(host), b"b").unwrap();
        let c = stage(&dirs::trust_meta_path(host), b"c").unwrap();
        assert!(a != b && b != c && a != c, "{a:?} {b:?} {c:?}");
        for tmp in [a, b, c] {
            fs::remove_file(tmp).unwrap();
        }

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

        // The exact shape a 0.3.x launcher wrote for a LIVE overlap window,
        // inside that launcher's own bounds: accepted a day ago (its window
        // closed 90 days after acceptance) and ending in 30 days (it refused
        // deadlines more than 90 days out). 0.3.x would accept `successor`
        // from this file.
        let now = now_unix();
        let legacy = serde_json::json!({
            "fingerprint": fingerprint(&key),
            "first_seen": "2026-01-01T00:00:00Z",
            "issuer": host,
            "rotation": {
                "next_fingerprint": fingerprint(&successor),
                "next_public_key": BASE64.encode(successor.as_bytes()),
                "not_after": format_unix_iso8601(now + 30 * 86_400),
                "accepted_at": format_unix_iso8601(now - 86_400),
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

    /// Codex B1: a TOFU reader checks "no pin", stalls, and a confirmed
    /// rotation pins the advisory key in that window. The stalled first-use
    /// write must not replace the confirmed pin; it is a mismatch.
    #[test]
    fn a_stalled_first_use_cannot_overwrite_a_confirmed_rotation() {
        let _home = temp_home();
        let host = "test.example";
        let confirmed = make_key();
        let unconfirmed = make_key();

        let err = pin_or_load_with(
            host,
            &unconfirmed,
            || {
                assert!(load_pinned(host).unwrap().is_none());
                rotate_confirmed(host, &confirmed, &fingerprint(&confirmed)).unwrap();
            },
            || {},
        )
        .unwrap_err();

        assert!(matches!(err, Error::TrustViolation { .. }), "{err:?}");
        let pinned = load_pinned(host).unwrap().unwrap();
        assert_eq!(pinned.key, confirmed);
        assert_eq!(pinned.metadata.fingerprint, fingerprint(&confirmed));
    }

    /// The same window, when the other writer pinned the same key: fine.
    #[test]
    fn a_first_use_that_lost_the_race_to_the_same_key_succeeds() {
        let _home = temp_home();
        let host = "test.example";
        let key = make_key();
        let pinned = pin_or_load_with(
            host,
            &key,
            || {
                create_pin_if_absent(host, &key, false, || {}).unwrap();
            },
            || {},
        )
        .unwrap();
        assert_eq!(pinned.key, key);
    }

    /// A rotation swaps only the pin it read. Another rotation that lands
    /// between its read and its swap wins; this one refuses and writes
    /// nothing.
    #[test]
    fn rotation_is_a_compare_and_swap_against_the_pin_it_read() {
        let _home = temp_home();
        let host = "test.example";
        let original = make_key();
        pin_or_load(host, &original).unwrap();
        let first = make_key();
        let second = make_key();

        let err = rotate_confirmed_with(host, &second, &fingerprint(&second), || {
            rotate_confirmed(host, &first, &fingerprint(&first)).unwrap();
        })
        .unwrap_err();

        assert!(matches!(err, Error::TrustRotate(_)), "{err:?}");
        assert!(err.to_string().contains("changed while rotating"), "{err}");
        assert_eq!(load_pinned(host).unwrap().unwrap().key, first);
        // The lock was released: a fresh attempt goes through.
        rotate_confirmed(host, &second, &fingerprint(&second)).unwrap();
        assert_eq!(load_pinned(host).unwrap().unwrap().key, second);
    }

    /// A rotation that read "no pin" does not replace a first-use pin that
    /// appeared before its swap.
    #[test]
    fn rotation_from_no_pin_does_not_replace_a_pin_that_appeared() {
        let _home = temp_home();
        let host = "test.example";
        let confirmed = make_key();
        let tofu = make_key();
        let err = rotate_confirmed_with(host, &confirmed, &fingerprint(&confirmed), || {
            pin_or_load(host, &tofu).unwrap();
        })
        .unwrap_err();
        assert!(matches!(err, Error::TrustRotate(_)), "{err:?}");
        assert_eq!(load_pinned(host).unwrap().unwrap().key, tofu);
    }

    /// A held rotation lock refuses a second rotation, which then names it.
    #[test]
    fn a_held_rotation_lock_is_refused_and_named() {
        let _home = temp_home();
        let host = "test.example";
        let original = make_key();
        pin_or_load(host, &original).unwrap();
        let _held = RotationLock::acquire(host).unwrap();
        let new_key = make_key();
        let err = rotate_confirmed(host, &new_key, &fingerprint(&new_key)).unwrap_err();
        assert!(err.to_string().contains(".lock"), "{err}");
        assert_eq!(load_pinned(host).unwrap().unwrap().key, original);
    }

    #[test]
    fn create_new_atomic_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin");
        assert!(create_new_atomic(&path, b"first").unwrap());
        assert!(!create_new_atomic(&path, b"second").unwrap());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        let leftovers = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 1, "staging files left behind");
    }

    /// A first use that won the link, then a confirmed rotation replaced
    /// that pin before the first use wrote its sidecar: the confirmed pin
    /// and its sidecar survive, and the first use is a mismatch, not a
    /// success under a key it was never offered.
    #[test]
    fn a_rotation_after_a_first_use_link_keeps_its_pin_and_sidecar() {
        let _home = temp_home();
        let host = "test.example";
        let confirmed = make_key();
        let unconfirmed = make_key();

        let err = pin_or_load_with(
            host,
            &unconfirmed,
            || {},
            || {
                rotate_confirmed(host, &confirmed, &fingerprint(&confirmed)).unwrap();
            },
        )
        .unwrap_err();

        assert!(matches!(err, Error::TrustViolation { .. }), "{err:?}");
        assert_eq!(load_pinned(host).unwrap().unwrap().key, confirmed);
        let sidecar: TrustMetadata =
            serde_json::from_str(&fs::read_to_string(dirs::trust_meta_path(host)).unwrap())
                .unwrap();
        assert_eq!(sidecar.fingerprint, fingerprint(&confirmed));
    }

    fn lock_is_free(host: &str) -> bool {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(dirs::trust_dir().join(format!("{host}.lock")))
            .unwrap();
        // Dropping the probe handle releases the probe's own lock.
        file.try_lock().is_ok()
    }

    /// Ruling round 2, item 1: releasing a lock never affects another
    /// owner's. The lock file is deleted and recreated by another owner
    /// while the first still holds its handle; when the first releases, the
    /// new owner's lock survives.
    // Unix only: on Windows a deleted, still-open file stays delete-pending,
    // so its name cannot be recreated until the first handle closes.
    #[cfg(unix)]
    #[test]
    fn releasing_a_lock_never_releases_another_owners_lock() {
        let _home = temp_home();
        let host = "test.example";
        let first = RotationLock::acquire(host).unwrap();
        fs::remove_file(dirs::trust_dir().join(format!("{host}.lock"))).unwrap();
        let second = RotationLock::acquire(host).unwrap();
        drop(first);
        assert!(
            !lock_is_free(host),
            "releasing the first lock released the second owner's"
        );
        assert!(
            dirs::trust_dir().join(format!("{host}.lock")).exists(),
            "the release deleted the second owner's lock file"
        );
        drop(second);
        assert!(lock_is_free(host));
    }

    /// The lock is exclusive while held and free again once released, with
    /// no file to clean up (the OS lock dies with its handle or process).
    #[test]
    fn the_lock_is_exclusive_and_released_with_its_handle() {
        let _home = temp_home();
        let host = "test.example";
        let held = RotationLock::acquire(host).unwrap();
        assert!(!lock_is_free(host));
        drop(held);
        assert!(lock_is_free(host));
        let _again = RotationLock::acquire(host).unwrap();
    }

    /// A handle whose file was unlinked between its open and its lock does
    /// not count as holding the lock.
    #[cfg(unix)]
    #[test]
    fn a_lock_on_an_unlinked_file_is_not_a_lock() {
        let _home = temp_home();
        let host = "test.example";
        drop(RotationLock::acquire(host).unwrap());
        let path = dirs::trust_dir().join(format!("{host}.lock"));
        let stale = fs::File::open(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(!still_named_by(&stale, &path));
        fs::write(&path, b"").unwrap();
        assert!(!still_named_by(&stale, &path));
        let fresh = fs::File::open(&path).unwrap();
        assert!(still_named_by(&fresh, &path));
    }

    /// The trust directory and the lock file are private to the user, so no
    /// other user can open the lock file to hold it.
    #[cfg(unix)]
    #[test]
    fn the_trust_dir_and_lock_file_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let _home = temp_home();
        let host = "test.example";
        let _held = RotationLock::acquire(host).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dirs::trust_dir()), 0o700);
        assert_eq!(mode(&dirs::trust_dir().join(format!("{host}.lock"))), 0o600);
    }

    /// `acquire` itself re-checks the inode: the lock file is unlinked and
    /// recreated between its open and its lock, and the guard it returns
    /// holds the file the path names now, which a probe cannot lock.
    #[cfg(unix)]
    #[test]
    fn acquire_retakes_a_lock_whose_file_was_replaced_before_locking() {
        use std::os::unix::fs::MetadataExt;
        let _home = temp_home();
        let host = "test.example";
        let guard = RotationLock::acquire_with(host, |path| {
            fs::remove_file(path).unwrap();
            fs::write(path, b"").unwrap();
        })
        .unwrap();
        let path = dirs::trust_dir().join(format!("{host}.lock"));
        assert_eq!(
            guard._file.metadata().unwrap().ino(),
            fs::metadata(&path).unwrap().ino(),
            "the guard holds the replaced file, not the one the path names"
        );
        assert!(!lock_is_free(host));
        drop(guard);
        assert!(lock_is_free(host));
    }
}
