// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! Test-only isolation of process-global environment state.
//!
//! Two guarantees, both airtight under parallel `cargo test`:
//!
//! 1. ONE lock ([`lock`]) serializes every test that mutates `HUITZO_HOME`,
//!    `PATH` or any other process-global variable.
//! 2. `dirs::huitzo_home()` / `dirs::home_dir_or_panic()` never resolve to the
//!    real user home under `cfg(test)`: an unset `HUITZO_HOME` resolves to a
//!    per-process scratch directory, and a path outside the system temp dir
//!    panics ([`assert_scratch`]). A test that forgets the lock can fail, but it
//!    can never read or write `~/.huitzo`.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// The single lock for env-mutating tests. Do not add another.
pub fn lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Per-process scratch home used whenever `HUITZO_HOME` is unset in a test.
pub fn scratch_home() -> PathBuf {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let p = std::env::temp_dir().join(format!("huitzo-test-home-{}", std::process::id()));
        std::fs::create_dir_all(&p).expect("create scratch test home");
        p
    })
    .clone()
}

/// Panic unless `path` is inside the system temp dir.
pub fn assert_scratch(path: &Path) {
    assert!(
        path.starts_with(std::env::temp_dir()),
        "test resolved a home path outside the temp dir ({}): tests must never touch the real home",
        path.display()
    );
}
