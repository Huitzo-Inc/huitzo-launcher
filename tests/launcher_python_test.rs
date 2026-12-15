// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! Integration tests for `huitzo --launcher-python <script> [args…]` (#86)
//! — the Claude Code plugin-hook path.
//!
//! These drive the real binary against a `tempfile` HUITZO_HOME whose
//! "managed venv" runs the machine's own Python (a symlink on Unix, a real
//! `python -m venv --without-pip` on Windows — an isolated `Scripts` tree
//! otherwise finds no stdlib). No test touches `~/.huitzo`, the network, or
//! the update machinery, and the exit-code and UTF-8 assertions are exactly
//! the hook contract:
//!
//! * the script's exit code propagates verbatim, including 0, 1, 2 and 3;
//! * an environment problem exits the dedicated code (3) with one stderr
//!   line, never 0 (a never-ran hook would look like a pass) and never 2
//!   (Claude Code reads that as BLOCK on PreToolUse / "do not stop" on Stop);
//! * stdin reaches the script and its stdout comes back unchanged, UTF-8
//!   included;
//! * a `--launcher-version` sitting in front of the flag (the fail-open shim
//!   for launchers ≤ 0.4.0) does not win against a launcher that knows the
//!   flag;
//! * everything after the script name reaches the script verbatim.
//!
//! Tests skip cleanly (rather than fail) on a host with no Python at all;
//! CI's ubuntu- and windows-latest runners both ship one.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_huitzo");

/// Exit code of `huitzo --launcher-python` when the script cannot run at
/// all — mirror of `errors::LAUNCHER_PYTHON_ERROR`, which lives only in the
/// binary. 3: distinct from the script's vocabulary of 0/1/2.
const DEDICATED: i32 = 3;

/// The venv interpreter path under `home`, mirroring `dirs::venv_python()`
/// without reading this process's `HUITZO_HOME` (the launcher gets the env
/// variable per-invocation instead).
fn venv_python_path(home: &Path) -> PathBuf {
    if cfg!(windows) {
        home.join("venv").join("Scripts").join("python.exe")
    } else {
        home.join("venv").join("bin").join("python")
    }
}

/// The machine's Python, resolved to a concrete executable, or `None` when
/// the host has none (CI images and every real Huitzo host have one).
fn system_python() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3", "python"]
    };
    for name in names {
        let Ok(out) = Command::new(name)
            .arg("-c")
            .arg("import sys; print(sys.executable)")
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}

/// A fresh HUITZO_HOME whose managed venv runs the host's real Python, plus
/// its `scripts/` directory. `None` when the host has no Python — callers
/// treat that as a skip, not a failure.
fn home_with_python() -> Option<tempfile::TempDir> {
    let real = system_python()?;
    let home = tempfile::tempdir().unwrap();
    let venv = home.path().join("venv");
    fs::create_dir_all(home.path().join("scripts")).unwrap();

    #[cfg(unix)]
    {
        fs::create_dir_all(venv.join("bin")).unwrap();
        // A symlink, not a copy: CPython resolves it to find its stdlib,
        // while a copied binary would be an interpreter without a library.
        std::os::unix::fs::symlink(&real, venv.join("bin").join("python")).unwrap();
    }
    #[cfg(windows)]
    {
        // A copied python.exe alone finds no stdlib or DLLs; a real (pip-
        // less) venv is the smallest layout that runs.
        let status = Command::new(&real)
            .arg("-m")
            .arg("venv")
            .arg("--without-pip")
            .arg(&venv)
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
    }

    assert!(venv_python_path(home.path()).is_file());
    Some(home)
}

/// Write `body` to `<home>/scripts/<name>` and return its path as a string.
fn script(home: &Path, name: &str, body: &str) -> String {
    let path = home.join("scripts").join(name);
    fs::write(&path, body).unwrap();
    path.to_string_lossy().into_owned()
}

/// Run the launcher with `HUITZO_HOME` pointed at a scratch home and a
/// neutral cwd, capturing everything.
fn launcher(home: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("HUITZO_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .current_dir(home)
        .output()
        .expect("launcher binary starts")
}

fn code(out: &Output) -> i32 {
    out.status
        .code()
        .expect("the launcher exits with a code, not a signal")
}

/// Assert one single-line stderr message from the launcher's own failure
/// path, and the dedicated exit code that must accompany it.
fn assert_one_line_failure(out: &Output) {
    let err = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = err.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "stderr was not one line: {err:?}");
    assert!(
        lines[0].starts_with("huitzo: --launcher-python: "),
        "stderr line is not the contract: {err:?}"
    );
    assert_eq!(code(out), DEDICATED, "{err:?}");
    assert_ne!(code(out), 0);
    assert_ne!(code(out), 2, "2 is Claude Code's BLOCK code");
}

#[test]
fn script_exit_codes_propagate_exactly() {
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    // 2 in particular: a PreToolUse hook BLOCKS with it, and that meaning
    // must survive the launcher untouched.
    for n in [0, 1, 2, 3, 42] {
        let s = script(
            home.path(),
            &format!("exit_{n}.py"),
            &format!("import sys\nsys.exit({n})\n"),
        );
        let out = launcher(home.path(), &["--launcher-python", &s]);
        assert_eq!(code(&out), n, "script asked to exit {n}:\n{out:?}");
    }
}

#[test]
fn stdin_and_stdout_pass_through_byte_for_byte_including_utf8() {
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    // Á, Í, ñ and an emoji outside the BMP — on Windows they must survive
    // even where the console code page is cp1252, which is what `-X utf8`
    // buys on this path.
    let payload = "hook: Á Í ñ 🎉\n".as_bytes().to_vec();

    let in_path = home.path().join("scripts").join("stdin.bin");
    fs::write(&in_path, &payload).unwrap();
    let echo = script(
        home.path(),
        "echo.py",
        "import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())\n",
    );

    let out = Command::new(BIN)
        .args(["--launcher-python", &echo])
        .env("HUITZO_HOME", home.path())
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .current_dir(home.path())
        .stdin(Stdio::from(fs::File::open(&in_path).unwrap()))
        .output()
        .expect("launcher binary starts");
    assert_eq!(code(&out), 0, "{out:?}");
    assert_eq!(out.stdout, payload, "stdin did not round-trip unchanged");

    // And text-mode output: the script PRINTS the characters, so their
    // arrival as UTF-8 proves the interpreter is in UTF-8 mode.
    let greet = script(
        home.path(),
        "greet.py",
        "print(\"Á\", \"Í\", \"ñ\", \"🎉\")\n",
    );
    let out = launcher(home.path(), &["--launcher-python", &greet]);
    assert_eq!(code(&out), 0, "{out:?}");
    // A CPython that does not recognise a mode flag warns on stderr and
    // carries on in the locale encoding — which on a UTF-8 Linux host still
    // "passes" the byte comparison below. The empty stderr is what proves
    // `-X utf8` was actually applied rather than tolerated, and it is what
    // the real-Windows run of this suite pins.
    assert!(
        out.stderr.is_empty(),
        "the launcher or interpreter complained: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Windows text-mode stdout renders the newline as CRLF; the contract is
    // the characters arriving as UTF-8 (c381/c38d/c3b1/f09f8e89 — proven on
    // real Windows, where without `-X utf8` these came out as cp1252), not
    // the line terminator. Drop CRs before comparing.
    let mut got = out.stdout.clone();
    got.retain(|b| *b != b'\r');
    assert_eq!(got, "Á Í ñ 🎉\n".as_bytes(), "script stdout was not UTF-8");
}

#[test]
fn environment_failures_use_the_dedicated_code_and_one_line() {
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    let dir = home.path().join("scripts"); // a directory is not a script

    // No script argument at all, a script that does not exist, a script
    // that is a directory: each is one line on stderr and exit 3.
    let missing_path = home.path().join("scripts").join("nope.py");
    for args in [
        vec!["--launcher-python"],
        vec!["--launcher-python", missing_path.to_str().unwrap()],
        vec!["--launcher-python", dir.to_str().unwrap()],
    ] {
        let out = launcher(home.path(), &args);
        assert_one_line_failure(&out);
    }

    // And the managed venv itself missing: same contract, with an ordinary
    // script that exists.
    let empty = tempfile::tempdir().unwrap();
    let real_script = {
        let s = empty.path().join("x.py");
        fs::write(&s, "import sys\nsys.exit(0)\n").unwrap();
        s.to_string_lossy().into_owned()
    };
    let out = launcher(empty.path(), &["--launcher-python", &real_script]);
    assert_one_line_failure(&out);
    // A broken venv outranks an even-broken script: the interpreter check
    // comes first, so the message names the venv.
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("venv"), "{err:?}");
}

#[test]
fn launcher_version_before_the_flag_does_not_win() {
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    // The exact hook argv: the version flag leads so old launchers fail
    // open, and `--use-installed` may precede it too. A launcher that
    // knows `--launcher-python` runs the script instead of printing.
    let ran = script(
        home.path(),
        "ran.py",
        "import sys\nsys.stdout.buffer.write(b\"RAN \" + \" \".join(sys.argv[1:]).encode())\n",
    );
    let out = launcher(
        home.path(),
        &[
            "--launcher-version",
            "--use-installed",
            "--launcher-python",
            &ran,
            "PreToolUse",
        ],
    );
    assert_eq!(code(&out), 0, "{out:?}");
    assert!(
        out.stdout.starts_with(b"RAN PreToolUse"),
        "the script did not run: {out:?}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("huitzo-launcher"),
        "version won: {stdout:?}"
    );
}

#[test]
fn arguments_after_the_script_reach_it_verbatim() {
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    let dump = script(
        home.path(),
        "dump.py",
        "import sys\nsys.stdout.buffer.write((\"\\n\".join(sys.argv[1:]) + \"\\n\").encode(\"utf-8\"))\n",
    );
    // Arguments that collide with launcher flags must be script arguments
    // — the flag scan looks only at argv around `--launcher-python`.
    let out = launcher(
        home.path(),
        &[
            "--launcher-python",
            &dump,
            "--launcher-update",
            "--launcher-version",
            "--launcher-detect",
            "--",
            "é",
        ],
    );
    assert_eq!(code(&out), 0, "{out:?}");
    let stdout_text = String::from_utf8_lossy(&out.stdout).into_owned();
    let got: Vec<&str> = stdout_text.lines().collect();
    assert_eq!(
        got,
        vec![
            "--launcher-update",
            "--launcher-version",
            "--launcher-detect",
            "--",
            "é"
        ],
        "script argv was rewritten: {got:?}"
    );
}

#[test]
fn the_path_touches_no_file_and_no_network() {
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    let s = script(home.path(), "noop.py", "import sys\nsys.exit(0)\n");

    let before = snapshot(home.path());
    let out = launcher(home.path(), &["--launcher-python", &s]);
    assert_eq!(code(&out), 0, "{out:?}");
    let after = snapshot(home.path());

    // A manifest written here would mean the update path ran; a new
    // uv-version.txt or sdk/ tree would mean uv/capability staging ran.
    // None of that is allowed, so nothing in the scratch home may change.
    assert_eq!(before, after, "the scratch HUITZO_HOME changed");
    assert!(!home.path().join("manifest.json").exists());
}

/// Names + sizes + mtimes of everything under `root`, for change detection.
fn snapshot(root: &Path) -> BTreeMap<String, (u64, std::time::SystemTime)> {
    let mut entries = BTreeMap::new();
    let mut queue = vec![root.to_path_buf()];
    while let Some(dir) = queue.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let mtime = meta
                .modified()
                .or_else(|_| meta.created())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            entries.insert(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                (meta.len(), mtime),
            );
            if path.is_dir() {
                queue.push(path);
            }
        }
    }
    entries
}

#[test]
fn killing_the_launcher_takes_the_script_with_it() {
    // The Job Object (`KILL_ON_JOB_CLOSE`) matters on Windows, where
    // Claude Code's hook timeout kills the launcher and Python would
    // otherwise keep running. On Unix the launcher execs into the script,
    // so killing it IS killing Python — the same assertion, one line of
    // implementation fewer.
    let Some(home) = home_with_python() else {
        eprintln!("skip: host has no Python");
        return;
    };
    let started = home.path().join("started");
    let survived = home.path().join("survived");
    // sleep(2), not a long sleep: if the kill does NOT take the child, the
    // survived marker must land long before the post-kill check window
    // closes, so the test cannot "pass" just by checking too early.
    let slow = script(
        home.path(),
        "slow.py",
        "import pathlib, sys, time\n\
         pathlib.Path(sys.argv[1]).write_text(\"up\")\n\
         time.sleep(2)\n\
         pathlib.Path(sys.argv[2]).write_text(\"survived\")\n",
    );

    let mut child = Command::new(BIN)
        .args([
            "--launcher-python",
            &slow,
            started.to_str().unwrap(),
            survived.to_str().unwrap(),
        ])
        .env("HUITZO_HOME", home.path())
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .current_dir(home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("launcher binary starts");

    // Wait for proof the script is actually running — otherwise killing
    // the launcher would "pass" this test even if the script had never
    // started.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !started.exists() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("the script never started within 30 s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    // The hook timeout: kill the launcher. With the job object in place
    // the OS takes the interpreter with it, so `sleep(5)` never returns
    // and the survived marker never lands.
    child.kill().expect("kill the launcher");
    child.wait().expect("reap the launcher");
    // Longer than the script's remaining sleep: a child that outlived the
    // launcher has written its marker by now.
    std::thread::sleep(std::time::Duration::from_millis(4_000));
    assert!(
        !survived.exists(),
        "the script outlived the launcher: {:?}",
        fs::read_to_string(&survived)
    );
}
