// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI integration tests for sigmaos-unshare.

use std::process::Command;

fn unshare(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigmaos-unshare"))
        .args(args)
        .output()
        .unwrap()
}

/// Probe once whether unprivileged user-namespace creation works; some
/// CI kernels restrict it via AppArmor/sysext.
fn userns_available() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| unshare(&["-r", "true"]).status.success())
}

fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn version_string() {
    let o = unshare(&["--version"]);
    assert!(o.status.success());
    assert_eq!(stderr(&o), "");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("unshare from util-linux"));
}

#[test]
fn help_exits_zero() {
    let o = unshare(&["--help"]);
    assert!(o.status.success());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("--map-root-user"));
    assert!(out.contains("--owner"));
}

#[test]
fn unknown_long_option() {
    let o = unshare(&["--bogus"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unrecognized option '--bogus'"));
    assert!(stderr(&o).contains("Try 'unshare --help'"));
}

#[test]
fn invalid_short_option() {
    let o = unshare(&["-Z"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("invalid option -- 'Z'"));
}

#[test]
fn monotonic_requires_time_ns() {
    let o = unshare(&["--monotonic=5", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("require unsharing of a time namespace"));
}

#[test]
fn bad_setuid_parse() {
    let o = unshare(&["--setuid=-1", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("failed to parse uid"));
}

#[test]
fn map_user_bad_name() {
    let o = unshare(&["--map-user=abc", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("failed to parse uid: 'abc'"));
}

#[test]
fn map_user_negative_range() {
    let o = unshare(&["--map-user=-1", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("Numerical result out of range"));
}

#[test]
fn bad_mapping() {
    let o = unshare(&["--map-users=bogus", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("invalid mapping 'bogus'"));
}

#[test]
fn bad_owner() {
    let o = unshare(&["--owner=0", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("failed to parse owner"));
}

#[test]
fn bad_setgroups_arg() {
    let o = unshare(&["--setgroups=bogus", "-r", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unsupported --setgroups argument 'bogus'"));
}

#[test]
fn bad_kill_child_signal() {
    let o = unshare(&["--kill-child=bogus", "-r", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unknown signal: bogus"));
}

#[test]
fn unshare_user_map_root_runs() {
    if !userns_available() {
        return; // userns restricted on this host
    }
    // -r maps current user to root inside a new user namespace (unprivileged).
    let o = unshare(&["-r", "id", "-u"]);
    assert!(o.status.success());
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "0");
}

#[test]
fn unshare_user_map_current_runs() {
    if !userns_available() {
        return; // userns restricted on this host
    }
    let o = unshare(&["-c", "id", "-u"]);
    assert!(o.status.success());
    let out = String::from_utf8_lossy(&o.stdout);
    assert_ne!(out.trim(), "0");
}

#[test]
fn mount_ns_requires_privilege() {
    let o = unshare(&["-m", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unshare failed"));
}

#[test]
fn nonexistent_root() {
    let o = unshare(&["--root=/nonexistent", "true"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("cannot change root directory"));
}

#[test]
fn exec_missing_program_rc127() {
    if !userns_available() {
        return; // userns restricted on this host
    }
    let o = unshare(&["-r", "--", "no-such-program-xyz"]);
    assert_eq!(o.status.code(), Some(127));
}
