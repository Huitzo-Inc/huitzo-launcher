// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

/// Returns the Huitzo home directory: `$HUITZO_HOME` or `~/.huitzo/`.
pub fn huitzo_home() -> PathBuf {
    let home = match std::env::var("HUITZO_HOME") {
        Ok(val) => PathBuf::from(val),
        #[cfg(test)]
        Err(_) => crate::test_env::scratch_home(),
        #[cfg(not(test))]
        Err(_) => dirs::home_dir()
            .expect("Cannot determine home directory")
            .join(".huitzo"),
    };
    #[cfg(test)]
    crate::test_env::assert_scratch(&home);
    home
}

/// Returns the managed venv directory: `<huitzo_home>/venv/`.
pub fn venv_dir() -> PathBuf {
    huitzo_home().join("venv")
}

/// Returns the path to the Python binary inside the managed venv.
pub fn venv_python() -> PathBuf {
    let venv = venv_dir();
    if cfg!(windows) {
        venv.join("Scripts").join("python.exe")
    } else {
        venv.join("bin").join("python")
    }
}

/// Returns the path to `manifest.json`.
pub fn manifest_path() -> PathBuf {
    huitzo_home().join("manifest.json")
}

/// Returns the launcher-managed bin directory: `<huitzo_home>/bin/`.
///
/// Holds the launcher binary itself and (huitzo#965 / task #38) the bundled `uv`. This
/// directory is prepended to `PATH` before exec so the CLI + its build subprocesses can
/// resolve `uv`.
pub fn bin_dir() -> PathBuf {
    huitzo_home().join("bin")
}

/// Returns the staged uv binary path: `<huitzo_home>/bin/uv` (`uv.exe` on Windows).
pub fn uv_bin() -> PathBuf {
    let name = if cfg!(windows) { "uv.exe" } else { "uv" };
    bin_dir().join(name)
}

/// Returns the directory uv installs managed CPython builds into:
/// `<huitzo_home>/python/`.
///
/// Passed to every uv invocation as `UV_PYTHON_INSTALL_DIR`. Keeping provisioned
/// interpreters under `$HUITZO_HOME` means the managed venv's base interpreter
/// lives in a tree the launcher owns, and a sandboxed `HUITZO_HOME` contains
/// everything first run creates.
pub fn uv_python_dir() -> PathBuf {
    huitzo_home().join("python")
}

/// Returns the uv version-stamp file: `<huitzo_home>/uv-version.txt`.
///
/// Records which pinned uv version is currently staged so a launch can short-circuit
/// the download when uv is already current (idempotency).
pub fn uv_version_stamp() -> PathBuf {
    huitzo_home().join("uv-version.txt")
}

/// Returns the user's home directory, panicking if unavailable.
pub fn home_dir_or_panic() -> PathBuf {
    #[cfg(test)]
    return crate::test_env::scratch_home();
    #[cfg(not(test))]
    dirs::home_dir().expect("Cannot determine home directory")
}

/// Returns the deployment SDK staging root: `<huitzo_home>/sdk/`.
///
/// Per-deployment trees live underneath as `sdk/<host>/<version>/`.
pub fn sdk_dir() -> PathBuf {
    huitzo_home().join("sdk")
}

/// Returns the deployment extension wheel staging root: `<huitzo_home>/ext/`.
///
/// Per-deployment trees live underneath as `ext/<host>/<name>/<version>/`.
pub fn ext_dir() -> PathBuf {
    huitzo_home().join("ext")
}

/// Returns the TOFU pinned-key directory: `<huitzo_home>/trust/`.
///
/// Per-deployment trust artefacts live here as `<host>.pubkey` (raw 32
/// bytes Ed25519) plus `<host>.json` (fingerprint + first-seen metadata).
pub fn trust_dir() -> PathBuf {
    huitzo_home().join("trust")
}

/// Returns the pinned-key path for a given deployment host.
pub fn pinned_key_path(host: &str) -> PathBuf {
    trust_dir().join(format!("{host}.pubkey"))
}

/// The base URL of the deployment last verified under its pin
/// (`<huitzo_home>/active-deployment-url`). Written by the capability
/// refresh, read by a marker-free `--launcher-trust-rotate`.
pub fn active_deployment_url_path() -> PathBuf {
    huitzo_home().join("active-deployment-url")
}

/// Returns the trust metadata sidecar path for a given deployment host.
pub fn trust_meta_path(host: &str) -> PathBuf {
    trust_dir().join(format!("{host}.json"))
}

/// Returns the path to the capability-refresh marker file written by the
/// Python CLI after `huitzo config set api_url` or `huitzo login`.
pub fn capability_refresh_marker() -> PathBuf {
    huitzo_home().join(".needs-capability-refresh")
}

/// Returns the lockfile path used to serialize concurrent capability /
/// bundle refreshes.
#[allow(dead_code)] // Wired in a follow-up; reserved for the flock guard.
pub fn capability_lock_path() -> PathBuf {
    huitzo_home().join(".capability.lock")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `f` with `HUITZO_HOME` pointing at `<temp>/<name>`, under the shared env lock.
    fn with_home<T>(name: &str, f: impl FnOnce(&Path) -> T) -> T {
        let _env = crate::test_env::lock();
        let root = std::env::temp_dir().join(name);
        unsafe { std::env::set_var("HUITZO_HOME", &root) };
        let out = f(&root);
        unsafe { std::env::remove_var("HUITZO_HOME") };
        out
    }

    #[test]
    fn huitzo_home_respects_env_override() {
        with_home("test-huitzo-home", |root| assert_eq!(huitzo_home(), root));
    }

    #[test]
    fn venv_python_path_is_under_venv() {
        with_home("test-huitzo-dirs", |root| {
            assert!(venv_python().starts_with(root.join("venv")));
        });
    }

    #[test]
    fn trust_paths_are_host_scoped() {
        with_home("test-huitzo-trust", |root| {
            assert_eq!(
                pinned_key_path("huitzo.ai"),
                root.join("trust").join("huitzo.ai.pubkey")
            );
            assert_eq!(
                trust_meta_path("staging.huitzo.ai"),
                root.join("trust").join("staging.huitzo.ai.json")
            );
            assert_eq!(sdk_dir(), root.join("sdk"));
            assert_eq!(ext_dir(), root.join("ext"));
        });
    }

    /// Regression: another test's `remove_var("HUITZO_HOME")` used to leave
    /// every concurrent resolver pointing at the real `~/.huitzo`, which
    /// parallel `cargo test` then wrote fixtures into.
    #[test]
    fn an_unset_home_never_resolves_to_the_real_home_under_test() {
        let _env = crate::test_env::lock();
        unsafe { std::env::remove_var("HUITZO_HOME") };
        let home = huitzo_home();
        assert!(home.starts_with(std::env::temp_dir()), "{}", home.display());
        if let Some(real) = dirs::home_dir() {
            assert!(
                !home.starts_with(real.join(".huitzo")),
                "{}",
                home.display()
            );
        }
        let user_home = home_dir_or_panic();
        assert!(user_home.starts_with(std::env::temp_dir()));
    }

    #[test]
    #[should_panic(expected = "never touch the real home")]
    fn a_home_outside_the_temp_dir_is_refused_under_test() {
        let _env = crate::test_env::lock();
        let outside = std::env::temp_dir()
            .parent()
            .unwrap()
            .join("huitzo-not-scratch");
        unsafe { std::env::set_var("HUITZO_HOME", &outside) };
        // The guard panics while the lock is held; poisoning is tolerated by `lock()`.
        let result = std::panic::catch_unwind(huitzo_home);
        unsafe { std::env::remove_var("HUITZO_HOME") };
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
    }
}
