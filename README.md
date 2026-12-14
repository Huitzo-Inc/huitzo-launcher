# Huitzo Launcher

Native launcher for the [Huitzo CLI](https://huitzo.ai). Manages a Python virtual environment, transparently keeps the CLI up to date, and ships the **in-launcher capability prober** that powers Huitzo Studio onboarding.

## What It Does

The launcher is a lightweight Rust binary (~3-5 MB) that:

1. **Selects** a Python the published CLI wheels support -- reusing one already on your system, or downloading a managed CPython when none matches. You do not need to install Python yourself.
2. **Creates** a managed virtual environment at `~/.huitzo/venv/`
3. **Installs** the `huitzo` CLI (compiled wheel from GitHub Releases)
4. **Checks** for updates in the background (non-blocking)
5. **Probes** your local prerequisites (`huitzo` / `claude` / `git`) and emits a structured capability report
6. **Execs** into the Python CLI -- zero runtime overhead

## Install — one command per supported OS

The bootstrap installs the launcher + CLI **and** runs the capability check
in a single copy-paste command. It asks for (and records) your informed
consent before installing any third-party software.

### macOS / Linux / WSL2

```sh
curl -sSf https://raw.githubusercontent.com/Huitzo-Inc/huitzo-launcher/main/install.sh | sh
```

Run in a terminal, this prompts for consent before installing. For
non-interactive environments (CI, containers, provisioning scripts), grant
consent up front with `HUITZO_ASSUME_YES=1`:

```sh
curl -sSf https://raw.githubusercontent.com/Huitzo-Inc/huitzo-launcher/main/install.sh | HUITZO_ASSUME_YES=1 sh
```

### Windows (PowerShell)

```powershell
iwr -useb https://raw.githubusercontent.com/Huitzo-Inc/huitzo-launcher/main/install.ps1 | iex
```

The Huitzo **CLI** installs and runs natively on Windows — no WSL required.
The Studio **runner** requires **WSL2** (its own outbound daemon and process
model assume a POSIX shell, and its bootstrap is the `curl | sh` script): to
pair a local runner on a Windows machine, install into WSL2 (Ubuntu) and run
the Linux command above inside your distro. In an administrator PowerShell run
`wsl --install -d Ubuntu`, restart, and finish Ubuntu's username/password
prompt (do not download Ubuntu or an ISO separately; the WSL welcome window can
be closed). See
[`docs/SUPPORT_MATRIX.md`](docs/SUPPORT_MATRIX.md) for the full support
matrix and rationale (admin-locked corporate machines are marked
unsupported).

### Claude Code (required)

The capability check requires Claude Code and a paid Claude plan (Pro, Max, Team
or Enterprise) or Anthropic Console account. Install it with Anthropic's native
installer (no Node.js needed), inside WSL2 on Windows:

```sh
curl -fsSL https://claude.ai/install.sh | bash
```

If `claude` is then "not found", add `~/.local/bin` to your PATH and open a new
terminal:

```sh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc && source ~/.bashrc
```

### Homebrew (macOS)

```sh
brew install Huitzo-Inc/tap/huitzo
```

### Manual

Download the latest binary for your platform from [Releases](https://github.com/Huitzo-Inc/huitzo-launcher/releases).

## Capability check

The launcher ships the prober that resolves the Studio onboarding
chicken-and-egg (the prober lives in the first thing you install, not in a
CLI you have not installed yet):

```sh
huitzo --launcher-detect          # structured JSON capability report
huitzo --launcher-detect --human  # readable summary
```

Exit code is `0` when every required tool (`huitzo`, `claude`, `git`) is
present and `1` when a required gap is open — so scripts can branch on
readiness. The JSON shape is the contract the Hub onboarding rail consumes.

## Consent & privacy

Before installing/executing any third-party software the launcher records
your decision (grant **and** decline) to a local, append-only,
**metadata-only** ledger at `~/.huitzo/consent.jsonl`. This is **not**
telemetry — it is never transmitted. No secrets are ever written there.

## Usage

```sh
# All commands pass through to the Python CLI
huitzo --version
huitzo pack new my-pack
huitzo pack dev

# Launcher-specific flags
huitzo --launcher-version              # Print launcher version
huitzo --launcher-bootstrap            # Force re-create the venv
huitzo --launcher-update               # Update the launcher binary itself
huitzo --launcher-detect               # Emit the capability report (JSON)
huitzo --launcher-detect --human       # Capability report (readable summary)
huitzo --use-installed <command>       # Force the managed ~/.huitzo/venv, skipping
                                       # local-checkout detection
huitzo --launcher-python <script.py> [args…]
                                       # Run a script on the managed venv's Python
                                       # — Claude Code plugin hooks (below)
huitzo --launcher-trust-rotate --fingerprint <value>
                                       # Re-pin a deployment's rotated key (below)
```

### Update checks

Before each command the launcher decides whether it is time to look for newer
launcher and CLI releases — at most once per 24 hours, recorded in
`~/.huitzo/manifest.json`. When it is, the command that crosses the line
**does not wait for the network**: it launches a hidden, detached copy of
itself to do the checking and continues immediately. Whatever that copy finds
(a staged launcher or CLI update, a deferral notice) is shown and applied on
the **next** run, not mid-command, so no invocation is ever delayed by a slow
or blackholed GitHub. The copy writes nothing but the manifest, prints
nothing, and never installs anything on its own.

Both release checks send a GitHub token (`GITHUB_TOKEN`, else `GH_TOKEN`) as
`Authorization: Bearer …` when one is set in the environment and the request
goes to `api.github.com` — raising the 60 req/hour unauthenticated allowance
that shared CI egress IPs exhaust routinely. No token is ever sent to another
host.

Set `HUITZO_SKIP_UPDATE_CHECK=1` (also `true`, `yes`, `on`) to turn both
launcher checks off; see the table below for the exact value rule. The Python
CLI has its own, separate `huitzo pack dev` dependency check (PyPI, cached in
`~/.config/huitzo/update_check.json`) that honours the same variable.

### Plugin hooks: `--launcher-python`

`huitzo --launcher-python <script.py> [args…]` runs `<script.py>` on the
managed venv's interpreter (`python -I -X utf8`) and does nothing else:
no update check, no capability refresh, no `uv` staging, no local-CLI
detection, no consent prompt, no network, and no file created or
modified. Stdin/stdout/stderr are inherited and the launcher exits with
the script's exit code, which makes it usable as a Claude Code exec-form
hook command on native Windows — no shell required:

```
huitzo --launcher-version --launcher-python hook.py PreToolUse
```

- The script's exit codes propagate exactly. Exit `2` stays the script's
  own — in Claude Code that is BLOCK on PreToolUse and "do not stop" on
  Stop.
- Environment failures (no managed venv interpreter, no script or not a
  file, spawn failure) print **one** line on stderr and exit `3`:
  deliberately neither `0` (a hook that never ran must not look like a
  pass) nor `2` (a broken environment must not block every tool call).
- `--launcher-version` leads the hook argv on purpose: launchers up to
  0.4.0 do not know `--launcher-python`, they answer the version and
  exit `0`, so hooks fail open against them. A launcher that knows the
  flag checks it first, ignores flags that appear before it, and passes
  everything after the script name to the script verbatim — even if it
  looks like a launcher flag.

### Deployment key rotation

The launcher pins each deployment's signing key on first contact
(`~/.huitzo/trust/`). If the deployment later serves a different key, every
command stops with a trust mismatch until you confirm the new key. Nothing the
deployment serves can move the pin on its own.

When a deployment announces a rotation:

1. Update the launcher first, if an update is offered: `huitzo --launcher-update`.
2. Take the new fingerprint **only** from the deployment's advisory email or
   status page, never from an error screen or a link the deployment serves.
3. Run `huitzo --launcher-trust-rotate --fingerprint <value>` (or the CLI's
   `huitzo ext trust-rotate --fingerprint <value>`, which also moves the CLI's
   own pin).

A missing or non-matching fingerprint is refused and the pin stays as it is.
Accepted spellings: `sha256:<64 hex>`, the bare 64 hex characters, or the
display form `SHA256:xxxxxxx:xxxxxxx:xxxxxxx:xxxxxxx:xxxx`, in any case.

### Running from a source checkout

Invoked from a `huitzo-cli` source checkout — or with an environment active
that already has `huitzo_cli` installed — the launcher runs **that** CLI
instead of the managed one and says so on stderr. It never silently substitutes
a different version. If a checkout is detected but no local `huitzo_cli` can be
found, the launcher refuses and names both paths rather than running code you
did not ask for. Use `--use-installed` (or `HUITZO_LAUNCHER_FORCE=1`) to
delegate to `~/.huitzo/venv` deliberately.

A checkout discovered by walking up from the current directory is only used
when it — and the `.venv` it selects — belong to you and are not
world-writable, so a `pyproject.toml` left in a shared directory cannot decide
which interpreter runs. An environment you activated yourself (`VIRTUAL_ENV`,
`UV_PROJECT_ENVIRONMENT`) is always honoured.

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `HUITZO_HOME` | Override home directory (default: `~/.huitzo/`) |
| `HUITZO_INDEX_URL` | Override PyPI index (e.g., TestPyPI URL) |
| `HUITZO_SKIP_UPDATE_CHECK` | Skip the launcher's update checks when set to `1`, `true`, `yes` or `on` (case- and space-insensitive). Any other value — including `0`, `false`, `no`, `x` and empty — does **not** skip. The Python CLI's update checker honours the same rule. |
| `HUITZO_ASSUME_YES` | Grant install consent non-interactively (still recorded in the consent ledger) |
| `HUITZO_BOOTSTRAP_CONSENTED` | Set by `install.sh`/`install.ps1` after up-front consent so first-run bootstrap does not re-prompt |
| `HUITZO_LAUNCHER_FORCE` | Always delegate to `~/.huitzo/venv`, skipping local-checkout detection (same as `--use-installed`) |
| `HUITZO_NO_MODIFY_PATH` | Skip the installer's `PATH` modification (`install.sh` / `install.ps1`) |
| `HUITZO_CA_BUNDLE` | PEM file of trust anchors to verify TLS against **instead of** the CA list compiled into the launcher. Needed behind a TLS-intercepting proxy, which the bundled list rejects by design. May hold a chain; on a managed machine the system bundle (`/etc/ssl/certs/ca-certificates.crt`) is usually the right value, since it already carries the public roots plus the corporate one. Covers the launcher's own requests; `uv` runs as a subprocess and needs `SSL_CERT_FILE` set to the same path. |
| `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` | Proxy to route the release-feed and download requests through, e.g. `http://proxy.corp:8080`. The scheme-less form (`proxy.corp:8080`) is accepted too, as are `https://`, `socks5://` and `user:password@` (credentials are redacted out of error messages). A value that cannot be parsed is refused rather than silently bypassed. |
| `NO_PROXY` | Comma-separated hosts to reach directly, e.g. `localhost,.internal.corp`. |

**These proxy variables used to be ignored.** Earlier launcher releases never
read them and always connected direct, so a stale value — a leftover VPN
profile, a decommissioned corporate proxy — did no harm. It does now: the
launcher routes through whatever they name, and an install that used to work
will fail if that proxy is dead. Unset the variable, or name the hosts it must
not apply to in `NO_PROXY`.

Requests on the install and update path are bounded: 15 s to connect (DNS, TCP,
proxy `CONNECT` and the TLS handshake), 30 s for response headers, and then 30 s
for a whole feed request or 15 minutes for a whole artefact download. Nothing
hangs indefinitely; a TLS failure names the proxy and CA settings that were in
effect. See [docs/SUPPORT_MATRIX.md](docs/SUPPORT_MATRIX.md), "Behind a
TLS-intercepting proxy".

## Build from Source

```sh
cargo build --release
```

## License

Source-available under the **Huitzo Source-Available License** — see
[LICENSE](LICENSE). The source is public for transparency and installation;
copying, modification, and redistribution require written permission from
Huitzo Inc.

"Huitzo" and the Huitzo logo are trademarks of Huitzo Inc. — see
[TRADEMARKS.md](TRADEMARKS.md).
