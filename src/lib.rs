// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! Huitzo launcher library surface.
//!
//! This crate normally ships as the `huitzo` binary (see `src/main.rs`).
//! The library target re-exports the modules so integration tests under
//! `tests/` can reach the trust + bundle stack without making each
//! function `pub` only for tests.

pub mod bundle;
pub mod capabilities;
pub mod consent;
pub mod dirs;
pub mod download;
pub mod errors;
pub mod keys;
pub mod local_cli;
pub mod manifest;
pub mod prober;
pub mod python;
pub mod update;
pub mod uv;
pub mod uv_manifest;
pub mod venv;

#[cfg(test)]
mod test_env;
