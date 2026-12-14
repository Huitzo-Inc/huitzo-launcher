# Changelog

Launcher releases are tagged `v<version>` (CLI releases use `cli-v*`).
Entries before 0.4.0 live in the GitHub release notes.

## Unreleased

### Added

- **`--launcher-python <script> [args…]`** — run a Python script on the
  managed venv's interpreter (`python -I -X utf8`) with nothing else on
  the path: no update check, capability refresh, `uv` staging, local-CLI
  detection, consent prompt or network, and no file created or modified.
  Stdio is inherited and the script's exit code propagates exactly,
  including 2 (Claude Code's BLOCK). Environment failures print one
  stderr line and exit 3 — never 0, never 2. The flag is checked before
  every other flag, so the documented hook argv
  `huitzo --launcher-version --launcher-python hook.py <event>` fails
  open (version + exit 0) on launchers up to 0.4.0 and runs the hook on
  this one; everything after the script name reaches the script
  verbatim. On Windows the interpreter is spawned into a Job Object with
  `KILL_ON_JOB_CLOSE`, so a hook timeout that kills the launcher also
  kills the script; on Unix the launcher execs into it
  (huitzo-launcher#86).

## 0.4.0 (unreleased)

Security release for the deployment trust-key rotation (Huitzo-Inc/huitzo#2369).
Threat model: an on-path attacker who holds a deployment's old signing key.

### Removed

- **Overlap-window key rotation.** A capability document's
  `next_public_key` / `next_key_not_after` / `next_key_attestation` fields are
  ignored. 0.3.x recorded a successor attested by the pinned key and promoted
  it on first use, so a holder of a stolen key could move every launcher's pin
  to a key of their own with two responses and no user action. A `rotation`
  record a 0.3.x launcher left in `~/.huitzo/trust/<host>.json` admits nothing
  and is dropped on the next write.
- The served `trust_advisory_url` is no longer read or shown.

### Changed

- **`--launcher-trust-rotate` requires `--fingerprint <value>`** and only
  re-pins to the key the deployment serves when the value names it (the
  spellings `huitzo ext trust-rotate` accepts: `sha256:<64 hex>`, bare hex, or
  the display form). It runs on its own, before the capability refresh, so it
  works from the state where a trust mismatch stops every other command, and
  it never starts the CLI. It fetches the key over https only (plain http only
  to loopback), follows no redirect, and requires the document to be signed
  by the key it advertises. A missing fingerprint exits 64, a wrong one 77,
  and neither touches the pin. The wrong-fingerprint error repeats no
  fingerprint.
- **The trust-mismatch message** names the checked commands
  (`huitzo --launcher-trust-rotate --fingerprint <value from the advisory
  email/status page>` or `huitzo ext trust-rotate --fingerprint ...`), tells the
  user to run `huitzo --launcher-update` first if an update is offered, and
  shows no link. It shows only the pinned fingerprint: the served key's
  fingerprint is no longer printed, so the screen an attacker causes never
  offers a value `--fingerprint` would accept.
- With no capability refresh pending, `--launcher-trust-rotate` targets the
  deployment's base URL as last verified under its pin (recorded in
  `~/.huitzo/active-deployment-url`, path prefix included, by every verified
  refresh, including on a local-CLI install with no launcher manifest). It
  never rebuilds a URL from the bare host; with nothing recorded it asks for
  `huitzo login` first.
- **Concurrent trust writes cannot replace a confirmed pin.** A first-contact
  pin is created link-if-absent and never overwrites an existing one (a
  process that lost the race compares against the winner: same key is fine,
  different is a trust mismatch). A rotation is a compare-and-swap against the
  pin it read, under a per-host OS lock (`flock` / `LockFileEx`) held on
  `<host>.lock` in the trust directory. The lock file is never deleted, and
  the OS releases the lock when its process ends, so a killed launcher leaves
  no stale lock. The trust directory is kept at 0700 and the lock file is
  created 0600, so no other user can open it to hold the lock.
- Minimum supported Rust version is now 1.89 (`File::lock`).
- `huitzo ext trust-rotate` reaches the CLI even with a capability refresh
  pending, so the CLI's own checked rotation is usable from the blocked state.
- Key fingerprints are displayed in the CLI's form,
  `SHA256:xxxxxxx:xxxxxxx:xxxxxxx:xxxxxxx:xxxx`, so the launcher and the CLI
  show one key the same way.
