// Copyright (c) 2026 Huitzo Inc. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Huitzo-Source-Available

//! `huitzo --launcher-python <script> [args…]` (#86) — run one Python script
//! on the managed venv's interpreter, and do nothing else.
//!
//! This is the path Claude Code plugin hooks run on: hook commands execute in
//! Claude Code's exec form (no shell), and on native Windows the only Python
//! we control is the managed venv's. The path deliberately runs **nothing**
//! else: no update check, no capability refresh, no `uv` staging, no local-CLI
//! detection, no consent prompt, no network, and it creates or modifies no
//! file. A hook runs on every tool call, so anything it costs is paid by
//! every user on every call; and a hook failing for an environmental reason
//! must not look like a hook that decided to block.
//!
//! # Why the flag is checked before every other flag
//!
//! Claude Code's hook exit-code contract makes 2 mean BLOCK (PreToolUse) and
//! "do not stop" (Stop), so this path must never return 2 by accident. The
//! hook argv therefore leads with `--launcher-version`: a launcher up to
//! 0.4.0 does not know `--launcher-python`, intercepts `--launcher-version`,
//! prints the version and exits 0 — the hook fails open on old launchers.
//! A launcher that *does* know the flag must answer it first, or the same
//! argv prints a version line instead of running the script.
//!
//! # Exit codes
//!
//! The script's own exit code propagates exactly, including 2. The
//! environment problems (no managed interpreter, no script, spawn failure)
//! and a child killed without an exit code all exit
//! [`errors::LAUNCHER_PYTHON_ERROR`] (3) after one line on stderr —
//! deliberately neither 0 (a hook that never ran would look like success)
//! nor 2 (a broken environment would block every tool call).

use std::path::Path;

use crate::dirs;
use crate::errors;

/// The flag that requests this path. Everything after it belongs to the
/// script: the first argument is the script, the rest are its argv, passed
/// verbatim even when they look like launcher flags.
pub const LAUNCHER_PYTHON_FLAG: &str = "--launcher-python";

/// Run the `--launcher-python` path if the flag is anywhere in `args`;
/// return normally when it is not.
///
/// Flags before it (including `--launcher-version` and `--use-installed`)
/// are ignored on this path — see the module docs for why that ordering is
/// the contract, not an accident.
pub fn run_if_requested(args: &[String]) {
    let Some(index) = args.iter().position(|a| a == LAUNCHER_PYTHON_FLAG) else {
        return;
    };
    let rest = &args[index + 1..];

    let Some(script) = rest.first().map(String::as_str) else {
        fail("no <script> argument after --launcher-python");
    };

    // Pre-checks, both before anything is spawned, each one a single line a
    // machine can log. A missing script and a directory are the same answer:
    // that is not a file to run.
    let python = dirs::venv_python();
    if !python.is_file() {
        fail(&format!(
            "the managed venv Python is not a file: {} — run `huitzo --launcher-bootstrap`",
            python.display()
        ));
    }
    if !Path::new(script).is_file() {
        fail(&format!("script is not a file: {script}"));
    }

    run_python(&python, &script_argv(script, &rest[1..]));
}

/// The interpreter argv: `-I -X utf8 <script> [args…]`.
///
/// `-I` (isolated: ignore the environment's PYTHONPATH/user-site and
/// cwd-driven `sys.path` surprises — a hook runs with whatever cwd Claude
/// Code gives it) and UTF-8 mode (the hook protocol is UTF-8 JSON on every
/// platform; Windows Python otherwise defaults text I/O to the ANSI code
/// page, cli#480).
///
/// `-X` and `utf8` MUST be separate argv elements: CPython parses
/// `-X utf8` as the flag plus its value, and a single element with an
/// embedded space is silently ignored. Caught on real Windows — the joined
/// form left stdout on cp1252 and a hook printing an emoji died with
/// `UnicodeEncodeError` — while a Linux test host with a UTF-8 locale could
/// not tell the flag had never applied.
fn script_argv(script: &str, args: &[String]) -> Vec<String> {
    let mut argv = vec![
        "-I".to_string(),
        "-X".to_string(),
        "utf8".to_string(),
        script.to_string(),
    ];
    argv.extend_from_slice(args);
    argv
}

/// Report one line and exit with the dedicated code. Never returns.
fn fail(detail: &str) -> ! {
    eprintln!("huitzo: {LAUNCHER_PYTHON_FLAG}: {detail}");
    std::process::exit(errors::LAUNCHER_PYTHON_ERROR);
}

/// Start `python` with `argv` (stdin/stdout/stderr inherited) and hand the
/// exit code back to the caller's process. Never returns.
fn run_python(python: &Path, argv: &[String]) -> ! {
    #[cfg(unix)]
    {
        // Exec rather than spawn+wait: the hook process *becomes* the script,
        // so Claude Code killing the hook kills Python directly and the exit
        // code propagates exactly — nothing left to translate.
        match crate::exec::exec_unix(python, argv) {
            Err(e) => fail(&format!("could not start {}: {e}", python.display())),
            Ok(()) => unreachable!("execvp only returns on failure"),
        }
    }

    #[cfg(windows)]
    {
        let mut child = match std::process::Command::new(python).args(argv).spawn() {
            Ok(child) => child,
            Err(e) => fail(&format!("could not start {}: {e}", python.display())),
        };
        kill_child_when_launcher_dies(&child);
        match child.wait() {
            // The script's code, exactly — 0, 1, 2, 3, anything.
            Ok(status) => match status.code() {
                Some(code) => std::process::exit(code),
                // No code means the child was terminated from outside
                // (console closed, job kill raced our own exit). Never 2,
                // never 0: see the module docs.
                None => fail(&format!(
                    "{} was terminated without an exit code",
                    python.display()
                )),
            },
            Err(e) => fail(&format!("could not wait for {}: {e}", python.display())),
        }
    }
}

/// Windows: put the child in a Job Object with `KILL_ON_JOB_CLOSE`, so a
/// Claude Code hook timeout (which kills the launcher process, not its
/// children) takes the Python interpreter with it instead of leaving an
/// orphan that outlives the conversation.
///
/// Best-effort by construction: every failure mode here — job creation,
/// limits, assignment, or the child exiting between spawn and assignment —
/// leaves the script running, which is still what the caller asked for. The
/// job handle is deliberately never closed while this process lives; closing
/// it would fire the kill now. The OS closes it when the launcher exits,
/// including under `TerminateProcess`.
#[cfg(windows)]
fn kill_child_when_launcher_dies(child: &std::process::Child) {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return;
    }

    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let limits_set = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    // windows-sys 0.101 hands back the raw `BOOL` (0 = failure), not a
    // result wrapper.
    if limits_set == 0 {
        unsafe { CloseHandle(job) };
        return;
    }

    let process = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, child.id()) };
    if !process.is_null() {
        // The result is ignored on purpose: the realistic failure is that
        // the script already exited (benign — there is nothing left to
        // orphan), and any other leaves the script running unjobbed, which
        // is the pre-#86 behaviour, not a regression.
        unsafe { AssignProcessToJobObject(job, process) };
        unsafe { CloseHandle(process) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dedicated exit code must survive as a number a hook wrapper can
    /// branch on: distinct from the script's vocabulary of 0/1/2.
    #[test]
    fn the_failure_code_is_neither_success_nor_block() {
        assert_eq!(errors::LAUNCHER_PYTHON_ERROR, 3);
        assert!(![0, 1, 2].contains(&errors::LAUNCHER_PYTHON_ERROR));
    }

    /// The regression the real-Windows run caught: `-X utf8` joined into
    /// one element is an option CPython accepts but never applies, so the
    /// mode flag must be spelled as exactly `-X`, `utf8`.
    #[test]
    fn utf8_mode_is_two_argv_elements_not_one() {
        let argv = script_argv("hook.py", &["PreToolUse".to_string(), "--flag".to_string()]);
        assert_eq!(
            argv,
            ["-I", "-X", "utf8", "hook.py", "PreToolUse", "--flag"]
        );
    }
}
