// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! The managed virtual environment at `<huitzo_home>/venv`.
//!
//! Built by `uv venv`, never by `python -m venv` (D1). Debian and Ubuntu split
//! `ensurepip` into a separate `python3.N-venv` package, so `python -m venv`
//! fails outright on a stock `apt install python3` host (#B3); `uv venv` writes
//! the environment itself and needs no such package.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::dirs;
use crate::errors::Error;
use crate::uv;

/// Check if the managed venv is healthy — cheaply, on every launch.
///
/// A venv is healthy if:
/// 1. The Python binary exists and is a file
/// 2. pyvenv.cfg exists
/// 3. the CLI the manifest records is present in site-packages — either as
///    `huitzo-<version>.dist-info` (the record `pip install` leaves) or as a
///    `huitzo_cli/` package directory with an `__init__.py`
///
/// This is file checks only — no interpreter is spawned — because it runs on
/// EVERY invocation and the import probe it replaces cost ~70 ms on Linux and
/// ~200 ms on Windows per command. The full [`cli_imports`] probe still runs
/// where its cost is already paid: after every install/update, as
/// [`crate::install::verify_install`] (#M8 — the reason this probe existed in
/// the first place, 14e91cd: it was the only gate between a broken install and
/// a false "Installed" line, and `verify_install` replaced it there), and in
/// `main.rs` as the confirmation before a flagged venv is destroyed. The
/// residual gap is documented at that call site.
pub fn is_healthy(expected_version: &str) -> bool {
    let python = dirs::venv_python();
    let pyvenv_cfg = dirs::venv_dir().join("pyvenv.cfg");

    python.is_file() && pyvenv_cfg.is_file() && cli_installed(expected_version)
}

/// The full import probe: spawn the venv's Python and `import huitzo_cli`.
///
/// ~70 ms on Linux, ~200 ms on Windows — deliberately NOT on the launch hot
/// path (#69). Call it only where a few seconds are about to be spent anyway
/// (the rebuild decision) or after an install, where the result changes what
/// the manifest may claim. `-P` for the reason `install.rs` gives for its
/// probe: without it a `huitzo_cli/` directory in the invocation cwd satisfies
/// the import and vouches for code the real `-P` invocation never loads. A
/// managed venv is guaranteed 3.11+ so the flag always exists there; a
/// hand-built older venv errors on the flag and is treated as unhealthy,
/// which is the safe direction from a position that rebuilds anyway.
pub fn cli_imports() -> bool {
    let python = dirs::venv_python();
    Command::new(&python)
        .args(["-P", "-c", "import huitzo_cli"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether site-packages shows evidence of the CLI the manifest records.
///
/// The dist-info form is version-checked: a venv that carries a *different*
/// huitzo than the manifest claims fails the cheap check and reaches the
/// [`cli_imports`] confirmation. The package-directory form is deliberately
/// version-agnostic — it is exactly what the old import probe could vouch for
/// (that *an* importable `huitzo_cli` is installed), and keeping it means a
/// healthy, merely-drifted environment never falls through to the expensive
/// probe on every launch.
fn cli_installed(expected_version: &str) -> bool {
    let expected = (!expected_version.is_empty())
        .then(|| format!("huitzo-{}.dist-info", expected_version.to_lowercase()));
    site_packages_dirs().iter().any(|sp| {
        let Ok(entries) = std::fs::read_dir(sp) else {
            return false;
        };
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name == "huitzo_cli" {
                return entry.path().join("__init__.py").is_file();
            }
            name.ends_with(".dist-info")
                && match expected.as_deref() {
                    // With no version recorded, ANY huitzo dist-info is
                    // evidence of an install; requiring a match there would
                    // guarantee a rebuild for a perfectly good venv.
                    Some(e) => name == e,
                    None => name.starts_with("huitzo-"),
                }
        })
    })
}

/// Where a venv keeps installed packages, across platforms and Pythons.
///
/// CPython (and therefore `uv venv`) uses `Lib\\site-packages` on Windows and
/// `lib/pythonX.Y/site-packages` on Unix. Rather than parse the version out of
/// pyvenv.cfg, list `lib/` and take every `python*` directory — a venv has at
/// most one, so this costs two directory reads and survives a version bump of
/// the managed interpreter with no code change.
fn site_packages_dirs() -> Vec<PathBuf> {
    let venv = dirs::venv_dir();
    let mut dirs = vec![venv.join("Lib").join("site-packages")];
    if let Ok(entries) = std::fs::read_dir(venv.join("lib")) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .to_lowercase()
                .starts_with("python")
            {
                dirs.push(entry.path().join("site-packages"));
            }
        }
    }
    dirs
}

/// Create the managed venv with `uv venv --python <spec>`.
///
/// `python_spec` is anything `uv` accepts for `--python`: an absolute path to a
/// discovered system interpreter, or a bare version like `3.13` resolving to a
/// uv-managed CPython.
///
/// `--seed` installs `pip` into the new environment. The launcher installs the
/// CLI wheel with `python -m pip` (see `install.rs`), and a `uv venv` is empty
/// by default, so seeding is what keeps that install path working.
///
/// Any partial environment is removed before the error is returned, so the
/// caller can try the next interpreter against a clean directory.
pub fn create(uv_bin: &Path, python_spec: &OsStr) -> Result<(), Error> {
    let venv_dir = dirs::venv_dir();
    let interpreter = python_spec.to_string_lossy().to_string();

    let output = uv::command(uv_bin)
        .arg("venv")
        .arg("--python")
        .arg(python_spec)
        .arg("--seed")
        .arg(&venv_dir)
        .output()
        .map_err(|e| Error::VenvCreate {
            interpreter: interpreter.clone(),
            detail: format!("could not run {}: {e}", uv_bin.display()),
        })?;

    if !output.status.success() {
        // Clean up partial venv on failure
        let _ = std::fs::remove_dir_all(&venv_dir);
        return Err(Error::VenvCreate {
            interpreter,
            detail: String::from_utf8_lossy(&output.stderr).to_string(),
        });
    }

    Ok(())
}

/// Remove the managed venv directory entirely.
pub fn destroy() -> Result<(), Error> {
    let venv_dir = dirs::venv_dir();
    if venv_dir.exists() {
        std::fs::remove_dir_all(&venv_dir)
            .map_err(|e| Error::VenvRemove(format!("{}: {e}", venv_dir.display())))?;
    }
    Ok(())
}

/// The interpreter the managed venv was built from, read out of `pyvenv.cfg`.
///
/// The honest answer to "which Python is the managed environment running",
/// including for a uv-provisioned CPython whose path the launcher never typed
/// out itself.
pub fn base_interpreter() -> Option<PathBuf> {
    let cfg = std::fs::read_to_string(dirs::venv_dir().join("pyvenv.cfg")).ok()?;
    resolve_base_interpreter(&cfg, |p| p.is_file())
}

/// Resolve the base interpreter from a `pyvenv.cfg` body.
///
/// `base-executable` when present (CPython 3.11+ writes it). `uv venv` does not,
/// so fall back to the `home` directory plus the interpreter name `version_info`
/// implies — probed through `exists` so a name that is not actually there is
/// never reported as the answer.
fn resolve_base_interpreter(cfg: &str, exists: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    if let Some(exe) = cfg_value(cfg, "base-executable") {
        return Some(PathBuf::from(exe));
    }
    let home = PathBuf::from(cfg_value(cfg, "home")?);

    let mut names: Vec<String> = Vec::new();
    if let Some(version) = cfg_value(cfg, "version_info") {
        let mut parts = version.split('.');
        if let (Some(major), Some(minor)) = (parts.next(), parts.next()) {
            names.push(exe_name(&format!("python{major}.{minor}")));
        }
    }
    names.push(exe_name("python3"));
    names.push(exe_name("python"));

    names.into_iter().map(|n| home.join(n)).find(|p| exists(p))
}

/// Platform-correct executable file name.
fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

/// Read a `key = value` entry out of a `pyvenv.cfg` body.
fn cfg_value(cfg: &str, key: &str) -> Option<String> {
    for line in cfg.lines() {
        let Some((k, value)) = line.split_once('=') else {
            continue;
        };
        if k.trim() == key {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- #69: the cheap launch-path health check ---------------------------

    /// `$HUITZO_HOME` is process-global; serialize the tests that point it at
    /// a scratch tree (same pattern as the feed-env guard in `download.rs`).
    static HOME_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_home<T>(f: impl FnOnce(&Path) -> T) -> T {
        let _guard = HOME_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("HUITZO_HOME", dir.path()) };
        let out = f(dir.path());
        unsafe { std::env::remove_var("HUITZO_HOME") };
        out
    }

    /// Lay out `$HUITZO_HOME/venv` like a managed environment.
    ///
    /// `python` is the CONTENTS of the interpreter file (`None` = no
    /// interpreter at all — pass garbage to prove no spawn happens). `pkg`
    /// packages go into both the Unix and the Windows site-packages location,
    /// so the assertions hold on either platform.
    fn make_venv(python: Option<&str>, cfg: bool, dist_info: Option<&str>, pkg: bool) {
        let venv = dirs::venv_dir();
        std::fs::create_dir_all(&venv).unwrap();
        if let Some(contents) = python {
            let py = dirs::venv_python();
            std::fs::create_dir_all(py.parent().unwrap()).unwrap();
            std::fs::write(&py, contents).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&py, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        if cfg {
            std::fs::write(
                venv.join("pyvenv.cfg"),
                "home = /usr/bin\nversion_info = 3.13.1\n",
            )
            .unwrap();
        }
        let sites = [
            venv.join("lib").join("python3.13").join("site-packages"),
            venv.join("Lib").join("site-packages"),
        ];
        for sp in sites {
            std::fs::create_dir_all(&sp).unwrap();
            if let Some(name) = dist_info {
                std::fs::create_dir_all(sp.join(name)).unwrap();
            }
            if pkg {
                let p = sp.join("huitzo_cli");
                std::fs::create_dir_all(&p).unwrap();
                std::fs::write(p.join("__init__.py"), "").unwrap();
            }
        }
    }

    #[test]
    fn a_complete_venv_is_healthy_without_spawning_anything() {
        with_home(|_home| {
            // The interpreter is GARBAGE bytes: if the check spawned it, this
            // would report unhealthy. File checks only, on every launch.
            make_venv(
                Some("#!/no/such/interpreter\ngarbage"),
                true,
                Some("huitzo-0.11.1.dist-info"),
                false,
            );
            assert!(is_healthy("0.11.1"));
        });
    }

    #[test]
    fn a_venv_with_no_installed_cli_is_unhealthy() {
        // Missing dist-info AND missing package dir — the #61 shape this
        // whole check exists to catch, at zero process spawns.
        with_home(|_home| {
            make_venv(Some("bin"), true, None, false);
            assert!(!is_healthy("0.11.1"));
        });
    }

    #[test]
    fn a_venv_with_a_dist_info_for_another_version_is_unhealthy() {
        with_home(|_home| {
            make_venv(Some("bin"), true, Some("huitzo-0.10.1.dist-info"), false);
            assert!(!is_healthy("0.11.1"));
        });
    }

    #[test]
    fn a_venv_without_pyvenv_cfg_is_unhealthy() {
        with_home(|_home| {
            make_venv(Some("bin"), false, Some("huitzo-0.11.1.dist-info"), false);
            assert!(!is_healthy("0.11.1"));
        });
    }

    #[test]
    fn a_venv_without_a_python_is_unhealthy() {
        with_home(|_home| {
            make_venv(None, true, Some("huitzo-0.11.1.dist-info"), true);
            assert!(!is_healthy("0.11.1"));
        });
    }

    #[test]
    fn the_package_dir_counts_whatever_its_version() {
        // Parity with the old import probe, which vouched for "an importable
        // huitzo_cli exists" and never read the version: a drifted-but-working
        // environment passes the cheap check and never pays the probe. The
        // version-matched dist-info is a tightening, not a loosening.
        with_home(|_home| {
            make_venv(Some("bin"), true, Some("huitzo-0.10.1.dist-info"), true);
            assert!(is_healthy("0.11.1"));
        });
    }

    #[test]
    fn an_unversioned_manifest_accepts_any_huitzo_dist_info() {
        // `huitzo_version` is never empty for a manifest we write, but the
        // empty expectation must not be a guaranteed rebuild.
        with_home(|_home| {
            make_venv(Some("bin"), true, Some("huitzo-0.9.0.dist-info"), false);
            assert!(is_healthy(""));
        });
    }

    #[test]
    fn the_import_probe_reports_false_rather_than_crashing() {
        // Garbage where the interpreter should be, and a venv that is absent
        // entirely: both are `false`, never a panic and never a hang.
        with_home(|_home| {
            make_venv(
                Some("garbage-not-an-interpreter"),
                true,
                Some("huitzo-0.11.1.dist-info"),
                false,
            );
            assert!(!cli_imports());
        });
        with_home(|_home| {
            assert!(!cli_imports());
        });
    }

    /// The exact `pyvenv.cfg` `uv venv 0.8.17` writes — no `base-executable`.
    const UV_CFG: &str = "home = /home/u/.huitzo/python/cpython-3.13.7-linux-x86_64-gnu/bin\n\
                          implementation = CPython\n\
                          uv = 0.8.17\n\
                          version_info = 3.13.7\n\
                          include-system-site-packages = false\n\
                          seed = true\n";

    #[test]
    fn base_executable_is_used_when_present() {
        let cfg = "home = /usr/bin\n\
                   version_info = 3.12.3\n\
                   base-executable = /usr/bin/python3.12\n";
        assert_eq!(
            resolve_base_interpreter(cfg, |_| true),
            Some(PathBuf::from("/usr/bin/python3.12"))
        );
    }

    #[test]
    fn uv_cfg_falls_back_to_home_plus_version_info() {
        let want = PathBuf::from(exe_name(
            "/home/u/.huitzo/python/cpython-3.13.7-linux-x86_64-gnu/bin/python3.13",
        ));
        assert_eq!(
            resolve_base_interpreter(UV_CFG, |p| p == want),
            Some(want.clone())
        );
    }

    #[test]
    fn fallback_only_reports_a_name_that_actually_exists() {
        // `python3.13` absent, `python3` present — the answer must be the one on
        // disk, not the first name we guessed.
        let want = PathBuf::from(exe_name(
            "/home/u/.huitzo/python/cpython-3.13.7-linux-x86_64-gnu/bin/python3",
        ));
        assert_eq!(
            resolve_base_interpreter(UV_CFG, |p| p == want),
            Some(want.clone())
        );
        // Nothing on disk at all: "unknown" must be distinguishable from a guess.
        assert_eq!(resolve_base_interpreter(UV_CFG, |_| false), None);
    }

    #[test]
    fn a_cfg_without_home_is_none() {
        assert_eq!(
            resolve_base_interpreter("include-system-site-packages = false\n", |_| true),
            None
        );
    }
}
