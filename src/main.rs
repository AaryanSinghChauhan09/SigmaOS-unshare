// SPDX-License-Identifier: GPL-3.0-or-later
//! unshare — run a program with some namespaces unshared from the parent.
//!
//! Faithful port of util-linux `unshare(1)` control flow: getopt,
//! namespace flags, uid/gid map setup (fork-synced helpers),
//! propagation/proc/binfmt mounts, setuid/setgid, keep-caps,
//! fork/kill-child, and exec fallback.

use sigmaos_unshare as su;
use std::io::Write;
use std::sync::OnceLock;

static PROG: OnceLock<String> = OnceLock::new();
static ARGV0: OnceLock<String> = OnceLock::new();

fn prog() -> &'static str {
    PROG.get().map(|s| s.as_str()).unwrap_or("unshare")
}

/// getopt diagnostics print argv[0] verbatim (glibc behavior).
fn argv0() -> &'static str {
    ARGV0.get().map(|s| s.as_str()).unwrap_or("unshare")
}

fn out(s: &str) {
    let mut so = std::io::stdout().lock();
    let _ = so.write_all(s.as_bytes());
    let _ = so.flush();
}

fn err_msg(s: &str) {
    let mut se = std::io::stderr().lock();
    let _ = se.write_all(s.as_bytes());
    let _ = se.flush();
}

fn errx(code: i32, msg: &str) -> ! {
    let p = prog();
    err_msg(&format!("{p}: {msg}\n"));
    std::process::exit(code);
}

/// err()-style: appends ": <strerror>" using the current errno.
fn err_errno(code: i32, msg: &str) -> ! {
    let p = prog();
    err_msg(&format!("{p}: {msg}: {}\n", su::errno_str(su::errno())));
    std::process::exit(code);
}

/// err() with an explicit errno captured earlier.
fn err_with(code: i32, msg: &str, e: i32) -> ! {
    let p = prog();
    err_msg(&format!("{p}: {msg}: {}\n", su::errno_str(e)));
    std::process::exit(code);
}

fn tryhelp(code: i32) -> ! {
    let p = prog();
    err_msg(&format!("Try '{p} --help' for more information.\n"));
    std::process::exit(code);
}

fn usage(progname: &str) {
    let u = "\nUsage:\n"
        .to_string()
        + &format!(" {progname} [options] [<program> [<argument>...]]\n")
        + "\nRun a program with some namespaces unshared from the parent.\n\nOptions:\n"
        + " -m, --mount[=<file>]      unshare mounts namespace\n"
        + " -u, --uts[=<file>]        unshare UTS namespace (hostname etc)\n"
        + " -i, --ipc[=<file>]        unshare System V IPC namespace\n"
        + " -n, --net[=<file>]        unshare network namespace\n"
        + " -p, --pid[=<file>]        unshare pid namespace\n"
        + " -U, --user[=<file>]       unshare user namespace\n"
        + " -C, --cgroup[=<file>]     unshare cgroup namespace\n"
        + " -T, --time[=<file>]       unshare time namespace\n"
        + "\n"
        + " --mount-proc[=<dir>]      mount proc filesystem first (implies --mount)\n"
        + " --mount-binfmt[=<dir>]    mount binfmt filesystem first (implies --user and --mount)\n"
        + " -l, --load-interp <file>  load binfmt definition in the namespace (implies --mount-binfmt)\n"
        + " --propagation slave|shared|private|unchanged\n"
        + "                           modify mount propagation in mount namespace\n"
        + " -R, --root <dir>          run the command with root directory set to <dir>\n"
        + " -w, --wd <dir>            change working directory to <dir>\n"
        + "\n"
        + " -S, --setuid <uid>        set uid in entered namespace\n"
        + " -G, --setgid <gid>        set gid in entered namespace\n"
        + " --map-user <uid>|<name>   map current user to uid (implies --user)\n"
        + " --map-group <gid>|<name>  map current group to gid (implies --user)\n"
        + " -r, --map-root-user       map current user to root (implies --user)\n"
        + " -c, --map-current-user    map current user to itself (implies --user)\n"
        + " --map-auto                map users and groups automatically (implies --user)\n"
        + " --map-users <inneruid>:<outeruid>:<count>\n"
        + "                           map count users from outeruid to inneruid (implies --user)\n"
        + " --map-groups <innergid>:<outergid>:<count>\n"
        + "                           map count groups from outergid to innergid (implies --user)\n"
        + " --owner <uid>:<gid>       set the user namespace owner (implies --user)\n"
        + "\n"
        + " -f, --fork                fork before launching <program>\n"
        + " --kill-child[=<signame>]  when dying, kill the forked child (implies --fork)\n"
        + "                             defaults to SIGKILL\n"
        + "\n"
        + " --setgroups allow|deny    control the setgroups syscall in user namespaces\n"
        + " --keep-caps               retain capabilities granted in user namespaces\n"
        + "\n"
        + " --monotonic <offset>      set clock monotonic offset (seconds) in time namespaces\n"
        + " --boottime <offset>       set clock boottime offset (seconds) in time namespaces\n"
        + "\n"
        + " -h, --help                display this help\n"
        + " -V, --version             display version\n\n"
        + "For more details see unshare(1).\n";
    out(&u);
    std::process::exit(0);
}

fn version(progname: &str) {
    out(&format!("{progname} from util-linux 2.41.3\n"));
    std::process::exit(0);
}

// ---- getopt_long -----------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum ArgKind {
    None,
    Required,
    Optional,
}

const OPT_KILLCHILD: i32 = 0x100;
const OPT_MOUNTPROC: i32 = 0x101;
const OPT_MOUNTBINFMT: i32 = 0x102;
const OPT_MAPUSER: i32 = 0x103;
const OPT_MAPUSERS: i32 = 0x104;
const OPT_MAPGROUP: i32 = 0x105;
const OPT_MAPGROUPS: i32 = 0x106;
const OPT_MAPAUTO: i32 = 0x107;
const OPT_MAPSUBIDS: i32 = 0x108;
const OPT_PROPAGATION: i32 = 0x109;
const OPT_SETGROUPS: i32 = 0x10a;
const OPT_KEEPCAPS: i32 = 0x10b;
const OPT_MONOTONIC: i32 = 0x10c;
const OPT_BOOTTIME: i32 = 0x10d;
const OPT_OWNER: i32 = 0x10e;

const LONGOPTS: &[(&str, i32, ArgKind)] = &[
    ("help", b'h' as i32, ArgKind::None),
    ("version", b'V' as i32, ArgKind::None),
    ("mount", b'm' as i32, ArgKind::Optional),
    ("uts", b'u' as i32, ArgKind::Optional),
    ("ipc", b'i' as i32, ArgKind::Optional),
    ("net", b'n' as i32, ArgKind::Optional),
    ("pid", b'p' as i32, ArgKind::Optional),
    ("user", b'U' as i32, ArgKind::Optional),
    ("cgroup", b'C' as i32, ArgKind::Optional),
    ("time", b'T' as i32, ArgKind::Optional),
    ("fork", b'f' as i32, ArgKind::None),
    ("kill-child", OPT_KILLCHILD, ArgKind::Optional),
    ("mount-proc", OPT_MOUNTPROC, ArgKind::Optional),
    ("mount-binfmt", OPT_MOUNTBINFMT, ArgKind::Optional),
    ("map-user", OPT_MAPUSER, ArgKind::Required),
    ("map-users", OPT_MAPUSERS, ArgKind::Required),
    ("map-group", OPT_MAPGROUP, ArgKind::Required),
    ("map-groups", OPT_MAPGROUPS, ArgKind::Required),
    ("map-root-user", b'r' as i32, ArgKind::None),
    ("map-current-user", b'c' as i32, ArgKind::None),
    ("map-auto", OPT_MAPAUTO, ArgKind::None),
    ("map-subids", OPT_MAPSUBIDS, ArgKind::None),
    ("owner", OPT_OWNER, ArgKind::Required),
    ("propagation", OPT_PROPAGATION, ArgKind::Required),
    ("setgroups", OPT_SETGROUPS, ArgKind::Required),
    ("keep-caps", OPT_KEEPCAPS, ArgKind::None),
    ("setuid", b'S' as i32, ArgKind::Required),
    ("setgid", b'G' as i32, ArgKind::Required),
    ("root", b'R' as i32, ArgKind::Required),
    ("wd", b'w' as i32, ArgKind::Required),
    ("monotonic", OPT_MONOTONIC, ArgKind::Required),
    ("boottime", OPT_BOOTTIME, ArgKind::Required),
    ("load-interp", b'l' as i32, ArgKind::Required),
];

fn opt_err_invalid_short(c: u8) -> ! {
    let p = argv0();
    err_msg(&format!("{p}: invalid option -- '{}'\n", c as char));
    tryhelp(1);
}

fn opt_err_unrecognized(raw: &str) -> ! {
    let p = argv0();
    err_msg(&format!("{p}: unrecognized option '--{raw}'\n"));
    tryhelp(1);
}

fn opt_err_ambiguous(raw: &str, matches: &[&str]) -> ! {
    let p = argv0();
    let mut m = format!("{p}: option '--{raw}' is ambiguous; possibilities:");
    for n in matches {
        m.push_str(&format!(" '--{n}'"));
    }
    m.push('\n');
    err_msg(&m);
    tryhelp(1);
}

fn opt_err_noarg(lname: &str) -> ! {
    let p = argv0();
    err_msg(&format!(
        "{p}: option '--{lname}' doesn't allow an argument\n"
    ));
    tryhelp(1);
}

fn opt_err_needarg(lname: &str) -> ! {
    let p = argv0();
    err_msg(&format!("{p}: option '--{lname}' requires an argument\n"));
    tryhelp(1);
}

fn match_long(raw: &str) -> Result<(usize, Option<String>), String> {
    let (n, val) = match raw.find('=') {
        Some(i) => (&raw[..i], Some(raw[i + 1..].to_string())),
        None => (raw, None),
    };
    for (i, (lname, _, _)) in LONGOPTS.iter().enumerate() {
        if *lname == n {
            return Ok((i, val));
        }
    }
    let matches: Vec<usize> = LONGOPTS
        .iter()
        .enumerate()
        .filter(|(_, (lname, _, _))| lname.starts_with(n))
        .map(|(i, _)| i)
        .collect();
    match matches.len() {
        0 => Err(format!("unrecognized\0{raw}")),
        1 => Ok((matches[0], val)),
        _ => Err(format!(
            "ambiguous\0{raw}\0{}",
            matches
                .iter()
                .map(|&i| LONGOPTS[i].0)
                .collect::<Vec<_>>()
                .join("\x01")
        )),
    }
}

// ---- numeric parsers (str2num_or_err family) -------------------------------

fn is_space_b(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// str2num_or_err(s,10,err,0,0) — signed i64, full consume.
fn parse_i64(s: &str) -> Result<i64, i32> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && is_space_b(b[i]) {
        i += 1;
    }
    if i >= b.len() {
        return Err(0);
    }
    let mut neg = false;
    if b[i] == b'-' || b[i] == b'+' {
        neg = b[i] == b'-';
        i += 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == ds || i != b.len() {
        return Err(0);
    }
    let digits = &s[ds..i];
    let mut v: i128 = 0;
    for c in digits.bytes() {
        v = v * 10 + (c - b'0') as i128;
        if v > (i64::MAX as i128) + 1 {
            return Err(libc::ERANGE);
        }
    }
    let v = if neg { -v } else { v };
    if v < i64::MIN as i128 || v > i64::MAX as i128 {
        return Err(libc::ERANGE);
    }
    Ok(v as i64)
}

/// strtoul_or_err — base-10 unsigned; negatives → ERANGE.
fn parse_u64(s: &str) -> Result<u64, i32> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && is_space_b(b[i]) {
        i += 1;
    }
    if i >= b.len() {
        return Err(0);
    }
    if b[i] == b'-' {
        return Err(libc::ERANGE);
    }
    if b[i] == b'+' {
        i += 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == ds || i != b.len() {
        return Err(0);
    }
    s[ds..i].parse::<u64>().map_err(|_| libc::ERANGE)
}

fn err_parse(errmesg: &str, s: &str, e: i32) -> ! {
    if e == libc::ERANGE {
        let p = prog();
        err_msg(&format!(
            "{p}: {errmesg}: '{s}': Numerical result out of range\n"
        ));
        std::process::exit(1);
    }
    errx(1, &format!("{errmesg}: '{s}'"));
}

/// get_user — passwd name lookup, else numeric uid.
/// `ul_getuserpw_str` + get_user — numeric (truncated to uid_t) or name.
fn get_user(s: &str) -> u32 {
    match su::ul_strtou64(s) {
        Ok(n) => n as u32,
        Err(libc::ERANGE) => err_with(1, &format!("failed to parse uid: '{s}'"), libc::ERANGE),
        Err(_) => match lookup_user(s) {
            Some(uid) => uid,
            None => errx(1, &format!("failed to parse uid: '{s}'")),
        },
    }
}

fn lookup_user(s: &str) -> Option<u32> {
    unsafe {
        let cs = std::ffi::CString::new(s).ok()?;
        let pw = libc::getpwnam(cs.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some((*pw).pw_uid)
        }
    }
}

/// get_group — numeric (truncated to gid_t) or group name.
fn get_group(s: &str) -> u32 {
    match su::ul_strtou64(s) {
        Ok(n) => n as u32,
        Err(libc::ERANGE) => err_with(1, &format!("failed to parse gid: '{s}'"), libc::ERANGE),
        Err(_) => match lookup_group(s) {
            Some(gid) => gid,
            None => errx(1, &format!("failed to parse gid: '{s}'")),
        },
    }
}

fn lookup_group(s: &str) -> Option<u32> {
    unsafe {
        let cs = std::ffi::CString::new(s).ok()?;
        let gr = libc::getgrnam(cs.as_ptr());
        if gr.is_null() {
            None
        } else {
            Some((*gr).gr_gid)
        }
    }
}

/// sscanf "%u:%u%n" — two unsigned ints separated by ':', nothing after.
fn parse_owner(s: &str) -> Option<(u32, u32)> {
    fn field(s: &str, pos: usize) -> Option<(u32, usize)> {
        let b = s.as_bytes();
        let mut i = pos;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut neg = false;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            neg = b[i] == b'-';
            i += 1;
        }
        let start = i;
        let mut v: u64 = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b[i] - b'0') as u64);
            i += 1;
        }
        if i == start {
            return None;
        }
        let val = if neg { 0u64.wrapping_sub(v) } else { v };
        Some((val as u32, i))
    }
    let (u, i) = field(s, 0)?;
    if i >= s.len() || s.as_bytes()[i] != b':' {
        return None;
    }
    let (g, j) = field(s, i + 1)?;
    if j != s.len() {
        return None;
    }
    Some((u, g))
}

/// pw_name for uid (read_subid_range needs it).
fn user_name(uid: u32) -> String {
    unsafe {
        let pw = libc::getpwuid(uid);
        if !pw.is_null() {
            let name = (*pw).pw_name;
            let cs = std::ffi::CStr::from_ptr(name);
            return cs.to_string_lossy().into_owned();
        }
    }
    uid.to_string()
}

/// signame_to_signum — case-insensitive, optional SIG prefix, names only.
fn signame_to_signum(s: &str) -> Option<i32> {
    const NAMES: &[(&str, i32)] = &[
        ("HUP", libc::SIGHUP),
        ("INT", libc::SIGINT),
        ("QUIT", libc::SIGQUIT),
        ("ILL", libc::SIGILL),
        ("TRAP", libc::SIGTRAP),
        ("ABRT", libc::SIGABRT),
        ("BUS", libc::SIGBUS),
        ("FPE", libc::SIGFPE),
        ("KILL", libc::SIGKILL),
        ("USR1", libc::SIGUSR1),
        ("SEGV", libc::SIGSEGV),
        ("USR2", libc::SIGUSR2),
        ("PIPE", libc::SIGPIPE),
        ("ALRM", libc::SIGALRM),
        ("TERM", libc::SIGTERM),
        ("STKFLT", 16),
        ("CHLD", libc::SIGCHLD),
        ("CONT", libc::SIGCONT),
        ("STOP", libc::SIGSTOP),
        ("TSTP", libc::SIGTSTP),
        ("TTIN", libc::SIGTTIN),
        ("TTOU", libc::SIGTTOU),
        ("URG", libc::SIGURG),
        ("XCPU", libc::SIGXCPU),
        ("XFSZ", libc::SIGXFSZ),
        ("VTALRM", libc::SIGVTALRM),
        ("PROF", libc::SIGPROF),
        ("WINCH", libc::SIGWINCH),
        ("IO", libc::SIGIO),
        ("PWR", libc::SIGPWR),
        ("SYS", libc::SIGSYS),
    ];
    let up = s.to_ascii_uppercase();
    let name = up.strip_prefix("SIG").unwrap_or(&up);
    NAMES.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

// ---- orchestration ---------------------------------------------------------

fn ns_flag(lval: i32) -> i32 {
    match lval {
        x if x == b'm' as i32 => su::CLONE_NEWNS,
        x if x == b'u' as i32 => su::CLONE_NEWUTS,
        x if x == b'i' as i32 => su::CLONE_NEWIPC,
        x if x == b'n' as i32 => su::CLONE_NEWNET,
        x if x == b'p' as i32 => su::CLONE_NEWPID,
        x if x == b'U' as i32 => su::CLONE_NEWUSER,
        x if x == b'C' as i32 => su::CLONE_NEWCGROUP,
        x if x == b'T' as i32 => su::CLONE_NEWTIME,
        _ => 0,
    }
}

fn set_ns_target(nss: &mut [su::NsTarget], flag: i32, path: &str) {
    for ns in nss.iter_mut() {
        if ns.ns_type == flag {
            ns.target = Some(path.to_string());
            return;
        }
    }
}

/// map_ids_external — exec newuidmap/newgidmap (never returns).
fn map_ids_external(idmapper: &str, ppid: i32, chain: &[su::MapRange]) -> ! {
    let mut args: Vec<String> = vec![ppid.to_string()];
    for m in chain {
        args.push(m.inner.to_string());
        args.push(m.outer.to_string());
        args.push(m.count.to_string());
    }
    let argrefs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match su::exec_cstr(idmapper, &argrefs) {
        Ok(_) => unreachable!(),
        Err(e) => su::errexec_prog(prog(), idmapper, e),
    }
}

/// Child half of map_ids_from_child (exits, never returns).
fn map_ids_child(ppid: i32, usermap: Option<su::MapChain>, groupmap: Option<su::MapChain>) -> ! {
    if unsafe { libc::geteuid() } == 0 {
        for (kind, chain) in [("uid_map", &usermap), ("gid_map", &groupmap)] {
            if let Some(ch) = chain {
                let path = format!("/proc/{ppid}/{kind}");
                match su::map_ids_internal(ppid, kind, ch) {
                    Ok(()) => {}
                    Err(su::MapIdsErr::TooLarge) => {
                        errx(1, &format!("{path} too large for kernel 4k limit"))
                    }
                    Err(su::MapIdsErr::Stage(su::ProcStage::Open, e)) => {
                        err_with(1, &format!("failed to open {path}"), e)
                    }
                    Err(su::MapIdsErr::Stage(su::ProcStage::Write, e)) => {
                        err_with(1, &format!("failed to write {path}"), e)
                    }
                }
            }
        }
        std::process::exit(0);
    }
    let mut pid: i32 = 0;
    if usermap.is_some() && groupmap.is_some() {
        pid = unsafe { libc::fork() };
        if pid < 0 {
            err_errno(1, "fork failed");
        }
        if pid > 0 {
            su::waitchild(pid);
        }
    }
    if pid == 0 {
        if let Some(ref u) = usermap {
            map_ids_external("newuidmap", ppid, u);
        }
    }
    if let Some(ref g) = groupmap {
        map_ids_external("newgidmap", ppid, g);
    }
    std::process::exit(0);
}

/// Child half of bind_ns_files_from_child (exits, never returns).
fn bind_child(ppid: i32, ino: u64, mut nss: Vec<su::NsTarget>) -> ! {
    match su::get_mnt_ino(ppid) {
        Ok(now) if now != ino => {}
        _ => std::process::exit(1),
    }
    if let Err((src, target, e)) = su::bind_ns_files(ppid, &mut nss) {
        err_with(1, &format!("mount {src} on {target} failed"), e);
    }
    std::process::exit(0);
}

fn pidfd_open(pid: i32) -> i32 {
    unsafe { libc::syscall(libc::SYS_pidfd_open, pid as u32, 0) as i32 }
}

struct Opts {
    unshare_flags: i32,
    forkit: bool,
    mapuser: u32,
    mapgroup: u32,
    owneruser: u32,
    ownergroup: u32,
    usermap: Option<su::MapChain>,
    groupmap: Option<su::MapChain>,
    kill_child_signo: i32,
    procmnt: Option<String>,
    binfmt_mnt: Option<String>,
    newroot: Option<String>,
    newdir: Option<String>,
    newinterp: Option<String>,
    setgrpcmd: Option<su::SetgroupsCmd>,
    propagation: i64,
    keepcaps: bool,
    force_uid: bool,
    force_gid: bool,
    uid: u32,
    gid: u32,
    monotonic: i64,
    boottime: i64,
    force_monotonic: bool,
    force_boottime: bool,
    nss: Vec<su::NsTarget>,
    operands: Vec<String>,
}

fn parse_args(progname: &str, args: &[String]) -> Opts {
    let mut o = Opts {
        unshare_flags: 0,
        forkit: false,
        mapuser: u32::MAX,
        mapgroup: u32::MAX,
        owneruser: u32::MAX,
        ownergroup: u32::MAX,
        usermap: None,
        groupmap: None,
        kill_child_signo: 0,
        procmnt: None,
        binfmt_mnt: None,
        newroot: None,
        newdir: None,
        newinterp: None,
        setgrpcmd: None,
        propagation: su::PROPAGATION_DEFAULT,
        keepcaps: false,
        force_uid: false,
        force_gid: false,
        uid: 0,
        gid: 0,
        monotonic: 0,
        boottime: 0,
        force_monotonic: false,
        force_boottime: false,
        nss: su::namespace_files(),
        operands: Vec::new(),
    };

    let mut i = 0usize;
    let mut optind = args.len();
    'opts: while i < args.len() {
        let a = &args[i];
        if !a.starts_with('-') || a == "-" {
            optind = i;
            break 'opts;
        }
        if a == "--" {
            optind = i + 1;
            break 'opts;
        }
        if let Some(long) = a.strip_prefix("--") {
            match match_long(long) {
                Err(e) => {
                    let mut it = e.split('\0');
                    match it.next() {
                        Some("unrecognized") => opt_err_unrecognized(it.next().unwrap_or("")),
                        Some("ambiguous") => {
                            let raw = it.next().unwrap_or("");
                            let names: Vec<&str> = it
                                .next()
                                .unwrap_or("")
                                .split('\x01')
                                .filter(|s| !s.is_empty())
                                .collect();
                            opt_err_ambiguous(raw, &names);
                        }
                        _ => unreachable!(),
                    }
                }
                Ok((idx, val)) => {
                    let (lname, lval, kind) = LONGOPTS[idx];
                    let optarg: Option<String> = match kind {
                        ArgKind::None => {
                            if val.is_some() {
                                opt_err_noarg(lname);
                            }
                            None
                        }
                        ArgKind::Required => match val {
                            Some(v) => Some(v),
                            None => {
                                i += 1;
                                if i >= args.len() {
                                    opt_err_needarg(lname);
                                }
                                Some(args[i].clone())
                            }
                        },
                        ArgKind::Optional => val,
                    };
                    match lval {
                        x if x == b'h' as i32 => usage(progname),
                        x if x == b'V' as i32 => version(progname),
                        x if x == b'f' as i32 => o.forkit = true,
                        x if ns_flag(x) != 0 => {
                            let flag = ns_flag(lval);
                            o.unshare_flags |= flag;
                            if let Some(t) = optarg {
                                set_ns_target(&mut o.nss, flag, &t);
                            }
                        }
                        OPT_MOUNTPROC => {
                            o.unshare_flags |= su::CLONE_NEWNS;
                            o.procmnt = Some(optarg.unwrap_or_else(|| "/proc".to_string()));
                        }
                        OPT_MOUNTBINFMT => {
                            o.unshare_flags |= su::CLONE_NEWNS | su::CLONE_NEWUSER;
                            o.binfmt_mnt = Some(match optarg {
                                Some(v) => v,
                                None => {
                                    if o.procmnt.is_none() {
                                        o.procmnt = Some("/proc".to_string());
                                    }
                                    su::PATH_PROC_BINFMT_MISC.to_string()
                                }
                            });
                        }
                        OPT_MAPUSER => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            o.mapuser = get_user(optarg.as_deref().unwrap_or(""));
                        }
                        OPT_MAPGROUP => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            o.mapgroup = get_group(optarg.as_deref().unwrap_or(""));
                        }
                        x if x == b'r' as i32 => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            o.mapuser = 0;
                            o.mapgroup = 0;
                        }
                        x if x == b'c' as i32 => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            o.mapuser = unsafe { libc::geteuid() } as u32;
                            o.mapgroup = unsafe { libc::getegid() } as u32;
                        }
                        OPT_MAPUSERS | OPT_MAPGROUPS => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            let is_user = lval == OPT_MAPUSERS;
                            let s = optarg.unwrap_or_default();
                            let real_euid = unsafe { libc::geteuid() } as u32;
                            let uname = user_name(real_euid);
                            let path = if is_user {
                                su::PATH_SUBUID
                            } else {
                                su::PATH_SUBGID
                            };
                            let kpath = if is_user {
                                su::PATH_PROC_UIDMAP
                            } else {
                                su::PATH_PROC_GIDMAP
                            };
                            let chain = if is_user {
                                &mut o.usermap
                            } else {
                                &mut o.groupmap
                            };
                            match s.as_str() {
                                "auto" => {
                                    let m = su::read_subid_range(path, real_euid, &uname, false)
                                        .unwrap_or_else(|e| errx(1, &e));
                                    chain.get_or_insert_with(Vec::new).insert(0, m);
                                }
                                "subids" => {
                                    let m = su::read_subid_range(path, real_euid, &uname, true)
                                        .unwrap_or_else(|e| errx(1, &e));
                                    chain.get_or_insert_with(Vec::new).insert(0, m);
                                }
                                "all" => {
                                    let ch = su::read_kernel_map(kpath).unwrap_or_else(|e| {
                                        err_with(1, &format!("could not open '{kpath}'"), e)
                                    });
                                    for m in ch {
                                        chain.get_or_insert_with(Vec::new).insert(0, m);
                                    }
                                }
                                _ => match su::get_map_range(&s) {
                                    Some(m) => chain.get_or_insert_with(Vec::new).insert(0, m),
                                    None => errx(1, &format!("invalid mapping '{s}'")),
                                },
                            }
                        }
                        OPT_MAPAUTO | OPT_MAPSUBIDS => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            let identity = lval == OPT_MAPSUBIDS;
                            let real_euid = unsafe { libc::geteuid() } as u32;
                            let uname = user_name(real_euid);
                            for (path, chain) in [
                                (su::PATH_SUBUID, &mut o.usermap),
                                (su::PATH_SUBGID, &mut o.groupmap),
                            ] {
                                let m = su::read_subid_range(path, real_euid, &uname, identity)
                                    .unwrap_or_else(|e| errx(1, &e));
                                chain.get_or_insert_with(Vec::new).insert(0, m);
                            }
                        }
                        OPT_OWNER => {
                            o.unshare_flags |= su::CLONE_NEWUSER;
                            let s = optarg.unwrap_or_default();
                            match parse_owner(&s) {
                                Some((u, g)) => {
                                    o.owneruser = u;
                                    o.ownergroup = g;
                                }
                                None => errx(1, "failed to parse owner"),
                            }
                        }
                        OPT_SETGROUPS => {
                            let s = optarg.unwrap_or_default();
                            match su::setgroups_str2id(&s) {
                                Some(c) => o.setgrpcmd = Some(c),
                                None => errx(1, &format!("unsupported --setgroups argument '{s}'")),
                            }
                        }
                        OPT_PROPAGATION => {
                            let s = optarg.unwrap_or_default();
                            match su::parse_propagation(&s) {
                                Some(f) => o.propagation = f,
                                None => errx(1, &format!("unsupported propagation mode: {s}")),
                            }
                        }
                        OPT_KILLCHILD => {
                            o.forkit = true;
                            if let Some(s) = optarg {
                                match signame_to_signum(&s) {
                                    Some(v) => o.kill_child_signo = v,
                                    None => errx(1, &format!("unknown signal: {s}")),
                                }
                            } else {
                                o.kill_child_signo = libc::SIGKILL;
                            }
                        }
                        OPT_KEEPCAPS => o.keepcaps = true,
                        x if x == b'S' as i32 => {
                            let s = optarg.unwrap_or_default();
                            o.uid = match parse_u64(&s) {
                                Ok(v) => v as u32,
                                Err(e) => err_parse("failed to parse uid", &s, e),
                            };
                            o.force_uid = true;
                        }
                        x if x == b'G' as i32 => {
                            let s = optarg.unwrap_or_default();
                            o.gid = match parse_u64(&s) {
                                Ok(v) => v as u32,
                                Err(e) => err_parse("failed to parse gid", &s, e),
                            };
                            o.force_gid = true;
                        }
                        x if x == b'R' as i32 => o.newroot = optarg,
                        x if x == b'w' as i32 => o.newdir = optarg,
                        OPT_MONOTONIC => {
                            let s = optarg.unwrap_or_default();
                            o.monotonic = match parse_i64(&s) {
                                Ok(v) => v,
                                Err(e) => err_parse("failed to parse monotonic offset", &s, e),
                            };
                            o.force_monotonic = true;
                        }
                        OPT_BOOTTIME => {
                            let s = optarg.unwrap_or_default();
                            o.boottime = match parse_i64(&s) {
                                Ok(v) => v,
                                Err(e) => err_parse("failed to parse boottime offset", &s, e),
                            };
                            o.force_boottime = true;
                        }
                        x if x == b'l' as i32 => {
                            o.unshare_flags |= su::CLONE_NEWNS | su::CLONE_NEWUSER;
                            if o.binfmt_mnt.is_none() {
                                if o.procmnt.is_none() {
                                    o.procmnt = Some("/proc".to_string());
                                }
                                o.binfmt_mnt = Some(su::PATH_PROC_BINFMT_MISC.to_string());
                            }
                            o.newinterp = optarg;
                        }
                        _ => unreachable!(),
                    }
                }
            }
        } else {
            // short cluster; R,w,S,G,l take a required arg
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j] as u8;
                let arg: Option<String> = if matches!(c, b'R' | b'w' | b'S' | b'G' | b'l') {
                    if j + 1 < chars.len() {
                        Some(chars[j + 1..].iter().collect())
                    } else {
                        i += 1;
                        if i >= args.len() {
                            let p = argv0();
                            err_msg(&format!(
                                "{p}: option requires an argument -- '{}'\n",
                                c as char
                            ));
                            tryhelp(1);
                        }
                        Some(args[i].clone())
                    }
                } else {
                    None
                };
                match c {
                    b'h' => usage(progname),
                    b'V' => version(progname),
                    b'f' => o.forkit = true,
                    b'm' => o.unshare_flags |= su::CLONE_NEWNS,
                    b'u' => o.unshare_flags |= su::CLONE_NEWUTS,
                    b'i' => o.unshare_flags |= su::CLONE_NEWIPC,
                    b'n' => o.unshare_flags |= su::CLONE_NEWNET,
                    b'p' => o.unshare_flags |= su::CLONE_NEWPID,
                    b'U' => o.unshare_flags |= su::CLONE_NEWUSER,
                    b'C' => o.unshare_flags |= su::CLONE_NEWCGROUP,
                    b'T' => o.unshare_flags |= su::CLONE_NEWTIME,
                    b'r' => {
                        o.unshare_flags |= su::CLONE_NEWUSER;
                        o.mapuser = 0;
                        o.mapgroup = 0;
                    }
                    b'c' => {
                        o.unshare_flags |= su::CLONE_NEWUSER;
                        o.mapuser = unsafe { libc::geteuid() } as u32;
                        o.mapgroup = unsafe { libc::getegid() } as u32;
                    }
                    b'S' => {
                        let s = arg.clone().unwrap_or_default();
                        o.uid = match parse_u64(&s) {
                            Ok(v) => v as u32,
                            Err(e) => err_parse("failed to parse uid", &s, e),
                        };
                        o.force_uid = true;
                    }
                    b'G' => {
                        let s = arg.clone().unwrap_or_default();
                        o.gid = match parse_u64(&s) {
                            Ok(v) => v as u32,
                            Err(e) => err_parse("failed to parse gid", &s, e),
                        };
                        o.force_gid = true;
                    }
                    b'R' => o.newroot = arg,
                    b'w' => o.newdir = arg,
                    b'l' => {
                        o.unshare_flags |= su::CLONE_NEWNS | su::CLONE_NEWUSER;
                        if o.binfmt_mnt.is_none() {
                            if o.procmnt.is_none() {
                                o.procmnt = Some("/proc".to_string());
                            }
                            o.binfmt_mnt = Some(su::PATH_PROC_BINFMT_MISC.to_string());
                        }
                        o.newinterp = arg;
                    }
                    _ => opt_err_invalid_short(c),
                }
                if matches!(c, b'R' | b'w' | b'S' | b'G' | b'l') {
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }
    if optind < args.len() {
        o.operands = args[optind..].to_vec();
    }
    o
}

fn run(o: &mut Opts) -> ! {
    let real_euid = unsafe { libc::geteuid() } as u32;
    let real_egid = unsafe { libc::getegid() } as u32;
    if (o.force_monotonic || o.force_boottime) && (o.unshare_flags & su::CLONE_NEWTIME) == 0 {
        errx(
            1,
            "options --monotonic and --boottime require unsharing of a time namespace (-T)",
        );
    }

    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }

    let ppid = std::process::id() as i32;
    let npersists = o.nss.iter().filter(|n| n.target.is_some()).count() as i32;

    // persistent-namespace bind helper (mount ns only)
    let mut fd_bind: i32 = -1;
    let mut pid_bind: i32 = 0;
    if npersists > 0 && (o.unshare_flags & (su::CLONE_NEWNS | su::CLONE_NEWUSER)) != 0 {
        let ino = match su::get_mnt_ino(ppid) {
            Ok(v) => v,
            Err(e) => err_with(1, &format!("stat of /proc/{ppid}/ns/mnt failed"), e),
        };
        match su::fork_and_wait() {
            Ok((0, _fd)) => {
                // child: fork_and_wait already consumed the sync byte
                bind_child(ppid, ino, o.nss.clone());
            }
            Ok((pid, fd)) => {
                pid_bind = pid;
                fd_bind = fd;
            }
            Err(_) => err_errno(1, "fork failed"),
        }
    }

    // fold single-id maps into chains when --owner delegates the mapping
    if o.usermap.is_some() || (o.mapuser != u32::MAX && o.owneruser != u32::MAX) {
        let chain = o.usermap.get_or_insert_with(Vec::new);
        su::add_single_map_range(chain, real_euid, o.mapuser as i64);
        o.mapuser = u32::MAX;
    }
    if o.groupmap.is_some() || (o.mapgroup != u32::MAX && o.ownergroup != u32::MAX) {
        let chain = o.groupmap.get_or_insert_with(Vec::new);
        su::add_single_map_range(chain, real_egid, o.mapgroup as i64);
        o.mapgroup = u32::MAX;
    }

    // uid/gid map helper child
    let mut fd_idmap: i32 = -1;
    let mut pid_idmap: i32 = 0;
    if o.usermap.is_some() || o.groupmap.is_some() {
        match su::fork_and_wait() {
            Ok((0, _fd)) => {
                map_ids_child(ppid, o.usermap.clone(), o.groupmap.clone());
            }
            Ok((pid, fd)) => {
                pid_idmap = pid;
                fd_idmap = fd;
            }
            Err(_) => err_errno(1, "fork failed"),
        }
    }

    if o.ownergroup != u32::MAX {
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            err_errno(1, "setgroups failed");
        }
        if unsafe { libc::setgid(o.ownergroup) } != 0 {
            err_errno(1, "setgid() failed");
        }
    }
    if o.owneruser != u32::MAX && unsafe { libc::setuid(o.owneruser) } != 0 {
        err_errno(1, "setuid() failed");
    }

    if unsafe { libc::unshare(o.unshare_flags) } != 0 {
        err_errno(1, "unshare failed");
    }

    if o.usermap.is_some() || o.groupmap.is_some() {
        su::sync_with_child(pid_idmap, fd_idmap);
    }

    if o.force_boottime {
        if let Err((stage, e)) = su::settime(o.boottime, libc::CLOCK_BOOTTIME) {
            let msg = match stage {
                su::ProcStage::Open => "failed to open /proc/self/timens_offsets",
                su::ProcStage::Write => "failed to write to /proc/self/timens_offsets",
            };
            err_with(1, msg, e);
        }
    }
    if o.force_monotonic {
        if let Err((stage, e)) = su::settime(o.monotonic, libc::CLOCK_MONOTONIC) {
            let msg = match stage {
                su::ProcStage::Open => "failed to open /proc/self/timens_offsets",
                su::ProcStage::Write => "failed to write to /proc/self/timens_offsets",
            };
            err_with(1, msg, e);
        }
    }

    let mut pid: i32 = 0;
    let mut fd_parent_pid: i32 = -1;
    let mut oldsigset: libc::sigset_t = unsafe { std::mem::zeroed() };

    if o.forkit {
        unsafe {
            let mut sigset: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut sigset);
            libc::sigaddset(&mut sigset, libc::SIGINT);
            libc::sigaddset(&mut sigset, libc::SIGTERM);
            if libc::sigprocmask(libc::SIG_BLOCK, &sigset, &mut oldsigset) != 0 {
                err_errno(1, "sigprocmask block failed");
            }
        }
        if o.kill_child_signo != 0 {
            fd_parent_pid = pidfd_open(ppid);
            if fd_parent_pid < 0 {
                err_errno(1, "pidfd_open failed");
            }
        }
        pid = unsafe { libc::fork() };
        match pid {
            -1 => err_errno(1, "fork failed"),
            0 => unsafe {
                libc::sigprocmask(libc::SIG_SETMASK, &oldsigset, std::ptr::null_mut());
                if npersists > 0 && (o.unshare_flags & su::CLONE_NEWNS) != 0 {
                    libc::close(fd_bind);
                }
            },
            _ => {}
        }
    }

    if npersists > 0 && (pid != 0 || !o.forkit) {
        if pid_bind != 0 && (o.unshare_flags & (su::CLONE_NEWNS | su::CLONE_NEWUSER)) != 0 {
            su::sync_with_child(pid_bind, fd_bind);
        } else {
            let mut nss = o.nss.clone();
            if let Err((src, target, e)) = su::bind_ns_files(ppid, &mut nss) {
                err_with(1, &format!("mount {src} on {target} failed"), e);
            }
        }
    }

    if pid != 0 {
        let mut status: i32 = 0;
        loop {
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            if rc < 0 {
                let e = su::errno();
                if e == libc::EINTR {
                    continue;
                }
                err_errno(1, "waitpid failed");
            }
            break;
        }
        if libc::WIFEXITED(status) {
            std::process::exit(libc::WEXITSTATUS(status));
        }
        if libc::WIFSIGNALED(status) {
            let termsig = libc::WTERMSIG(status);
            if termsig != libc::SIGKILL {
                unsafe {
                    if libc::signal(termsig, libc::SIG_DFL) == libc::SIG_ERR {
                        err_errno(1, "signal handler reset failed");
                    }
                    let mut sigset: libc::sigset_t = std::mem::zeroed();
                    libc::sigemptyset(&mut sigset);
                    libc::sigaddset(&mut sigset, termsig);
                    if libc::sigprocmask(libc::SIG_UNBLOCK, &sigset, std::ptr::null_mut()) != 0 {
                        err_errno(1, "sigprocmask unblock failed");
                    }
                }
            }
            unsafe { libc::kill(libc::getpid(), termsig) };
            std::process::exit(128 + termsig);
        }
        err_errno(1, "child exit failed");
    }

    if o.kill_child_signo != 0 {
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, o.kill_child_signo, 0, 0, 0) } != 0 {
            err_errno(1, "prctl failed");
        }
        if fd_parent_pid != -1 {
            let mut pfd = libc::pollfd {
                fd: fd_parent_pid,
                events: libc::POLLIN,
                revents: 0,
            };
            let nfds = unsafe { libc::poll(&mut pfd, 1, 0) };
            if nfds < 0 {
                err_errno(1, "poll parent pidfd failed");
            }
            if nfds > 0 {
                std::process::exit(1);
            }
            unsafe { libc::close(fd_parent_pid) };
        }
    }

    if o.mapuser != u32::MAX && o.usermap.is_none() {
        if let Err(e) = su::map_id(su::PATH_PROC_UIDMAP, o.mapuser, real_euid) {
            proc_stage_err(su::PATH_PROC_UIDMAP, e);
        }
    }
    if o.mapgroup != u32::MAX && o.groupmap.is_none() {
        if o.setgrpcmd == Some(su::SetgroupsCmd::Allow) {
            errx(
                1,
                "options --setgroups=allow and --map-group are mutually exclusive",
            );
        }
        if let Err(e) = su::setgroups_control(su::SetgroupsCmd::Deny) {
            proc_stage_err(su::PATH_PROC_SETGROUPS, e);
        }
        if let Err(e) = su::map_id(su::PATH_PROC_GIDMAP, o.mapgroup, real_egid) {
            proc_stage_err(su::PATH_PROC_GIDMAP, e);
        }
    }
    if let Some(cmd) = o.setgrpcmd {
        if let Err(e) = su::setgroups_control(cmd) {
            proc_stage_err(su::PATH_PROC_SETGROUPS, e);
        }
    }

    if (o.unshare_flags & su::CLONE_NEWNS) != 0
        && o.propagation != 0
        && unsafe {
            libc::mount(
                c"none".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                o.propagation as libc::c_ulong,
                std::ptr::null(),
            )
        } != 0
    {
        err_errno(1, "cannot change root filesystem propagation");
    }

    if let Some(ref interp) = o.newinterp {
        if su::is_fixed(interp) {
            if let Some(ref root) = o.newroot {
                let _ = root;
                if unsafe {
                    libc::mount(
                        c"binfmt_misc".as_ptr(),
                        c"/proc/sys/fs/binfmt_misc".as_ptr(),
                        c"binfmt_misc".as_ptr(),
                        (su::MS_NOSUID | su::MS_NOEXEC | su::MS_NODEV) as libc::c_ulong,
                        std::ptr::null(),
                    )
                } != 0
                {
                    err_errno(1, &format!("mount {} failed", su::PATH_PROC_BINFMT_MISC));
                }
                if let Err(e) = su::load_interp(su::PATH_PROC_BINFMT_MISC, interp) {
                    err_with(
                        1,
                        &format!("write failed {}/register", su::PATH_PROC_BINFMT_MISC),
                        e,
                    );
                }
            }
        }
    }

    if let Some(ref root) = o.newroot {
        if unsafe {
            let cs = std::ffi::CString::new(root.as_str()).unwrap_or_default();
            libc::chroot(cs.as_ptr())
        } != 0
        {
            err_errno(1, &format!("cannot change root directory to '{root}'"));
        }
    }
    let eff_newdir = if o.newroot.is_some() {
        o.newdir.clone().or_else(|| Some("/".to_string()))
    } else {
        o.newdir.clone()
    };
    if let Some(ref dir) = eff_newdir {
        if unsafe {
            let cs = std::ffi::CString::new(dir.as_str()).unwrap_or_default();
            libc::chdir(cs.as_ptr())
        } != 0
        {
            err_errno(1, &format!("cannot chdir to '{dir}'"));
        }
    }

    if let Some(ref mnt) = o.procmnt {
        if o.newroot.is_none() && o.propagation != (su::MS_PRIVATE | su::MS_REC) {
            let rc = unsafe {
                libc::mount(
                    c"none".as_ptr(),
                    cstr(mnt).as_ptr(),
                    std::ptr::null(),
                    (su::MS_PRIVATE | su::MS_REC) as libc::c_ulong,
                    std::ptr::null(),
                )
            };
            if rc != 0 && su::errno() != libc::EINVAL {
                err_errno(1, &format!("cannot change {mnt} filesystem propagation"));
            }
        }
        if unsafe {
            libc::mount(
                c"proc".as_ptr(),
                cstr(mnt).as_ptr(),
                c"proc".as_ptr(),
                (su::MS_NOSUID | su::MS_NOEXEC | su::MS_NODEV) as libc::c_ulong,
                std::ptr::null(),
            )
        } != 0
        {
            err_errno(1, &format!("mount {mnt} failed"));
        }
    }

    if let Some(ref mnt) = o.binfmt_mnt {
        if unsafe {
            libc::mount(
                c"binfmt_misc".as_ptr(),
                cstr(mnt).as_ptr(),
                c"binfmt_misc".as_ptr(),
                (su::MS_NOSUID | su::MS_NOEXEC | su::MS_NODEV) as libc::c_ulong,
                std::ptr::null(),
            )
        } != 0
        {
            err_errno(1, &format!("mount {mnt} failed"));
        }
    }
    if let Some(ref interp) = o.newinterp {
        let fixed_with_root = su::is_fixed(interp) && o.newroot.is_some();
        if !fixed_with_root {
            let mnt = o
                .binfmt_mnt
                .clone()
                .unwrap_or_else(|| su::PATH_PROC_BINFMT_MISC.to_string());
            if let Err(e) = su::load_interp(&mnt, interp) {
                err_with(1, &format!("write failed {mnt}/register"), e);
            }
        }
    }

    if o.force_gid {
        unsafe {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                err_errno(1, "setgroups failed");
            }
            if libc::setgid(o.gid) != 0 {
                err_errno(1, "setgid() failed");
            }
        }
    }
    if o.force_uid && unsafe { libc::setuid(o.uid) } != 0 {
        err_errno(1, "setuid() failed");
    }

    if o.keepcaps && (o.unshare_flags & su::CLONE_NEWUSER) != 0 {
        if let Err(e) = su::cap_permitted_to_ambient() {
            err_with(1, "capget failed", e);
        }
    }

    if !o.operands.is_empty() {
        let args: Vec<&str> = o.operands.iter().map(|s| s.as_str()).collect();
        match su::exec_cstr(&o.operands[0], &args) {
            Ok(_) => unreachable!(),
            Err(e) => su::errexec_prog(prog(), &o.operands[0], e),
        }
    }
    match su::exec_shell() {
        Ok(_) => unreachable!(),
        Err(e) => su::errexec_prog(prog(), &shell_path(), e),
    }
}

fn shell_path() -> String {
    std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
}

fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).unwrap_or_default()
}

/// Report a staged procfs write failure with the reference wording.
fn proc_stage_err(path: &str, e: (su::ProcStage, i32)) -> ! {
    let (stage, errno) = e;
    let verb = match stage {
        su::ProcStage::Open => "cannot open",
        su::ProcStage::Write => "write failed",
    };
    err_with(1, &format!("{verb} {path}"), errno)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let arg0 = argv.first().cloned().unwrap_or_default();
    let raw = arg0.rsplit('/').next().unwrap_or(&arg0).to_string();
    let progname = if raw == "sigmaos-unshare" {
        "unshare".to_string()
    } else {
        raw
    };
    let _ = PROG.set(progname.clone());
    let _ = ARGV0.set(arg0);
    let mut o = parse_args(&progname, &argv[1..]);
    run(&mut o);
}
