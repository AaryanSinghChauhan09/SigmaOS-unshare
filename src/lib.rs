// SPDX-License-Identifier: GPL-3.0-or-later
//! unshare — run a program with some namespaces unshared from the parent.
//!
//! Faithful port of util-linux `unshare(1)` semantics:
//!
//! - `unshare(2)` with CLONE_NEW* flags, optional per-namespace bind
//!   targets (`--mount=<file>` etc.)
//! - uid/gid mapping: `--map-user/-group/-root-user/-current-user`,
//!   `--map-users/--map-groups` ranges (`inner:outer:count` or the
//!   swapped `outer,inner,count` form), `--map-auto`, `--map-subids`,
//!   `/etc/subuid` + `/etc/subgid` lookup, `newuidmap`/`newgidmap`
//! - `add_single_map_range` overlap-splitting ported exactly
//! - `--setgroups allow|deny`, `--propagation`, `--mount-proc`,
//!   `--mount-binfmt`, `--load-interp`, `--root`, `--wd`,
//!   `--monotonic`/`--boottime` timens offsets, `--keep-caps`,
//!   `--fork`/`--kill-child`, exec fallback to `$SHELL`/`/bin/sh`

use std::io::Write;

/// CLONE_* namespace flags (sched.h).
pub use libc::{
    CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
    CLONE_NEWUTS,
};

/// `CLONE_NEWTIME` — not always in the libc crate.
pub const CLONE_NEWTIME: i32 = 0x00000080;

/// Mount propagation flags (linux/mount.h).
pub const MS_REC: i64 = 16384;
pub const MS_PRIVATE: i64 = 1 << 18;
pub const MS_SLAVE: i64 = 1 << 19;
pub const MS_SHARED: i64 = 1 << 20;
pub const MS_NOSUID: i64 = 2;
pub const MS_NODEV: i64 = 4;
pub const MS_NOEXEC: i64 = 8;
pub const MS_BIND: i64 = 4096;

/// `UNSHARE_PROPAGATION_DEFAULT`.
pub const PROPAGATION_DEFAULT: i64 = MS_REC | MS_PRIVATE;

pub const PATH_PROC_SETGROUPS: &str = "/proc/self/setgroups";
pub const PATH_SUBUID: &str = "/etc/subuid";
pub const PATH_SUBGID: &str = "/etc/subgid";
pub const PATH_PROC_UIDMAP: &str = "/proc/self/uid_map";
pub const PATH_PROC_GIDMAP: &str = "/proc/self/gid_map";
pub const PATH_PROC_BINFMT_MISC: &str = "/proc/sys/fs/binfmt_misc";
pub const PATH_PROC_TIMENS_OFFSETS: &str = "/proc/self/timens_offsets";

pub const PIPE_SYNC_BYTE: u64 = 0x06;

/// setgroups control action (mirrors the C enum).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SetgroupsCmd {
    /// SETGROUPS_DENY.
    Deny,
    /// SETGROUPS_ALLOW.
    Allow,
}

/// One `(type, name)` namespace bind target row.
#[derive(Clone)]
pub struct NsTarget {
    /// CLONE_NEW* flag this target applies to.
    pub ns_type: i32,
    /// procfs entry name (`ns/mnt`, `ns/pid_for_children`, ...).
    pub name: &'static str,
    /// User-supplied bind target path, if any.
    pub target: Option<String>,
}

/// All namespace files in C table order.
pub fn namespace_files() -> Vec<NsTarget> {
    vec![
        NsTarget {
            ns_type: CLONE_NEWUSER,
            name: "ns/user",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWCGROUP,
            name: "ns/cgroup",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWIPC,
            name: "ns/ipc",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWUTS,
            name: "ns/uts",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWNET,
            name: "ns/net",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWPID,
            name: "ns/pid_for_children",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWNS,
            name: "ns/mnt",
            target: None,
        },
        NsTarget {
            ns_type: CLONE_NEWTIME,
            name: "ns/time_for_children",
            target: None,
        },
    ]
}

/// Parsed `--setgroups` argument.
pub fn setgroups_str2id(s: &str) -> Option<SetgroupsCmd> {
    match s {
        "deny" => Some(SetgroupsCmd::Deny),
        "allow" => Some(SetgroupsCmd::Allow),
        _ => None,
    }
}

/// `parse_propagation` — name → MS_* flag set; Err(()) on unknown.
pub fn parse_propagation(s: &str) -> Option<i64> {
    match s {
        "slave" => Some(MS_REC | MS_SLAVE),
        "private" => Some(MS_REC | MS_PRIVATE),
        "shared" => Some(MS_REC | MS_SHARED),
        "unchanged" => Some(0),
        _ => None,
    }
}

/// `setgroups_control` — write "allow"/"deny" to setgroups file.
/// ENOENT is ignored (kernel without userns setgroups control).
/// Which half of a procfs write failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcStage {
    Open,
    Write,
}

/// Result of a small procfs write: Ok, or (stage, errno).
pub type ProcResult = Result<(), (ProcStage, i32)>;

/// `write_all` — loop until every byte is written.
fn write_all(fd: i32, buf: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    while off < buf.len() {
        let r = unsafe {
            libc::write(
                fd,
                buf[off..].as_ptr() as *const libc::c_void,
                buf.len() - off,
            )
        };
        if r < 0 {
            return Err(errno());
        }
        if r == 0 {
            return Err(libc::EIO);
        }
        off += r as usize;
    }
    Ok(())
}

pub fn setgroups_control(cmd: SetgroupsCmd) -> ProcResult {
    let text = match cmd {
        SetgroupsCmd::Deny => "deny",
        SetgroupsCmd::Allow => "allow",
    };
    let fd = unsafe { libc::open(cstr(PATH_PROC_SETGROUPS).as_ptr(), libc::O_WRONLY) };
    if fd < 0 {
        let e = errno();
        if e == libc::ENOENT {
            return Ok(());
        }
        return Err((ProcStage::Open, e));
    }
    let r = write_all(fd, text.as_bytes());
    unsafe { libc::close(fd) };
    r.map_err(|e| (ProcStage::Write, e))
}

/// `map_id` — write "from to 1" (no trailing newline) to a map file.
pub fn map_id(file: &str, from: u32, to: u32) -> ProcResult {
    let fd = unsafe { libc::open(cstr(file).as_ptr(), libc::O_WRONLY) };
    if fd < 0 {
        return Err((ProcStage::Open, errno()));
    }
    let buf = format!("{from} {to} 1");
    let r = write_all(fd, buf.as_bytes());
    unsafe { libc::close(fd) };
    r.map_err(|e| (ProcStage::Write, e))
}

/// Failure of `map_ids_internal`: buffer overflow or a stage+errno.
pub enum MapIdsErr {
    /// "%s too large for kernel 4k limit" (errx)
    TooLarge,
    Stage(ProcStage, i32),
}

/// `map_ids_internal` — write all ranges to /proc/<pid>/<type>.
pub fn map_ids_internal(pid: i32, kind: &str, chain: &[MapRange]) -> Result<(), MapIdsErr> {
    let path = format!("/proc/{pid}/{kind}");
    let mut buffer = String::new();
    for m in chain {
        buffer.push_str(&format!("{} {} {}\n", m.inner, m.outer, m.count));
    }
    if buffer.len() > 4096 {
        return Err(MapIdsErr::TooLarge);
    }
    let fd = unsafe {
        libc::open(
            cstr(&path).as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOCTTY,
        )
    };
    if fd < 0 {
        return Err(MapIdsErr::Stage(ProcStage::Open, errno()));
    }
    let r = write_all(fd, buffer.as_bytes());
    unsafe { libc::close(fd) };
    r.map_err(|e| MapIdsErr::Stage(ProcStage::Write, e))
}

/// `struct map_range` — one uid/gid mapping range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapRange {
    /// First ID inside the namespace (-1 stored as u32::MAX for auto).
    pub inner: u32,
    /// First ID outside the namespace.
    pub outer: u32,
    /// Length of the mapping.
    pub count: u32,
}

/// Chain = Vec with head-insert semantics preserved by the caller.
pub type MapChain = Vec<MapRange>;

/// `insert_map_range` — prepend to the chain.
pub fn insert_map_range(chain: &mut MapChain, map: MapRange) {
    chain.insert(0, map);
}

/// `get_map_range` — parse "inner:outer:count" or "outer,inner,count".
/// The comma form swaps inner/outer (faithful C sscanf quirk).
pub fn get_map_range(s: &str) -> Option<MapRange> {
    fn parse3(s: &str, sep: char) -> Option<(u32, u32, u32)> {
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() != 3 {
            return None;
        }
        let a = parse_u32_field(parts[0])?;
        let b = parse_u32_field(parts[1])?;
        let c = parse_u32_field(parts[2])?;
        Some((a, b, c))
    }
    // sscanf %u skips leading whitespace per field
    if let Some((a, b, c)) = parse3(s, ':') {
        return Some(MapRange {
            inner: a,
            outer: b,
            count: c,
        });
    }
    if let Some((a, b, c)) = parse3(s, ',') {
        return Some(MapRange {
            inner: b,
            outer: a,
            count: c,
        });
    }
    None
}

fn parse_u32_field(s: &str) -> Option<u32> {
    let t = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // sscanf %u: wraps on overflow (strtoul then truncate)
    let v: u64 = t.parse().unwrap_or(u64::MAX);
    Some(v as u32)
}

/// `read_subid_range` — first matching line in /etc/subuid|subgid.
/// `identity` → inner=outer ("subids" mode), else inner stays auto (-1).
pub fn read_subid_range(
    filename: &str,
    uid: u32,
    user_name: &str,
    identity: bool,
) -> Result<MapRange, String> {
    let content = std::fs::read_to_string(filename).map_err(|e| {
        format!(
            "could not open '{filename}': {}",
            errno_str(e.raw_os_error().unwrap_or(0))
        )
    })?;
    for line in content.lines() {
        let mut it = line.splitn(3, ':');
        let who = it.next().unwrap_or("");
        let start_s = match it.next() {
            Some(s) => s,
            None => continue,
        };
        let count_s = match it.next() {
            Some(s) => s.trim_end_matches('\n'),
            None => continue,
        };
        // match by name or numeric uid
        let matches = who == user_name
            || who
                .trim()
                .parse::<u64>()
                .map(|v| v == uid as u64)
                .unwrap_or(false);
        if !matches {
            continue;
        }
        let outer =
            parse_u32_field(start_s).ok_or_else(|| "failed to parse subid map".to_string())?;
        let count =
            parse_u32_field(count_s).ok_or_else(|| "failed to parse subid map".to_string())?;
        return Ok(MapRange {
            inner: if identity { outer } else { u32::MAX },
            outer,
            count,
        });
    }
    Err(format!(
        "no line matching user \"{user_name}\" in {filename}"
    ))
}

/// `read_kernel_map` — all ranges from /proc/self/{uid,gid}_map as
/// identity inner=outer=start mappings.
pub fn read_kernel_map(filename: &str) -> Result<MapChain, i32> {
    let content = std::fs::read_to_string(filename).map_err(|_| errno())?;
    let mut chain = Vec::new();
    for line in content.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        // sscanf " %u %*u %u" — first and third fields
        if let (Ok(start), Ok(count)) = (f[0].parse::<u32>(), f[2].parse::<u32>()) {
            insert_map_range(
                &mut chain,
                MapRange {
                    inner: start,
                    outer: start,
                    count,
                },
            );
        }
    }
    Ok(chain)
}

/// `add_single_map_range` — add a single-ID map, splitting existing
/// ranges so nothing overlaps. Ported operation-for-operation with
/// wrapping u32 arithmetic (C unsigned semantics).
pub fn add_single_map_range(chain: &mut MapChain, outer: u32, inner: i64) {
    let inner_u = inner as u32; // -1 → u32::MAX like C's (unsigned)-1
    let mut outer = outer;
    if inner_u.wrapping_add(1) == 0 {
        outer = u32::MAX;
    }
    let old = std::mem::take(chain);

    for map in old {
        let mut next_inner = map.inner;
        let next_outer = map.outer;
        let mut next_count = map.count;

        // "Start inner IDs from zero for an auto mapping"
        if map.inner.wrapping_add(1) == 0 {
            next_inner = 0;
        }

        // overlap → shrink count by one
        if inner_u.wrapping_add(1) != 0
            && ((outer >= next_outer && outer <= next_outer.wrapping_add(next_count))
                || (inner_u >= next_inner && inner_u <= next_inner.wrapping_add(next_count)))
        {
            next_count = next_count.wrapping_sub(1);
        }

        let outer_offset = if outer > next_outer {
            outer.wrapping_sub(next_outer).min(next_count)
        } else {
            0
        };
        let inner_offset = if inner_u > next_inner {
            inner_u.wrapping_sub(next_inner).min(next_count)
        } else {
            0
        };

        let mut lo = MapRange {
            inner: next_inner,
            outer: next_outer,
            count: 0,
        };
        lo.count = inner_offset.min(outer_offset);

        let mut mid = MapRange {
            inner: 0,
            outer: 0,
            count: 0,
        };
        mid.outer = lo.outer.wrapping_add(lo.count);
        if mid.outer == outer {
            mid.outer = mid.outer.wrapping_add(1);
        }
        mid.inner = lo.inner.wrapping_add(lo.count);
        if mid.inner == inner_u {
            mid.inner = mid.inner.wrapping_add(1);
        }
        mid.count = outer_offset.abs_diff(inner_offset);

        let mut hi = MapRange {
            inner: 0,
            outer: 0,
            count: 0,
        };
        hi.outer = mid.outer.wrapping_add(mid.count);
        if hi.outer == outer {
            hi.outer = hi.outer.wrapping_add(1);
        }
        hi.inner = mid.inner.wrapping_add(mid.count);
        if hi.inner == inner_u {
            hi.inner = hi.inner.wrapping_add(1);
        }
        hi.count = next_count.wrapping_sub(lo.count).wrapping_sub(mid.count);

        if hi.count != 0 {
            insert_map_range(chain, hi);
        }
        if mid.count != 0 {
            insert_map_range(chain, mid);
        }
        if lo.count != 0 {
            insert_map_range(chain, lo);
        }
    }

    if inner_u.wrapping_add(1) != 0 {
        insert_map_range(
            chain,
            MapRange {
                inner: inner_u,
                outer,
                count: 1,
            },
        );
    }
}

/// `is_fixed` — interp path contains ':F' after last ':'.
pub fn is_fixed(interp: &str) -> bool {
    match interp.rfind(':') {
        Some(i) => interp[i..].contains('F'),
        None => false,
    }
}

/// `settime` — write "<clk_id> <offset> 0" to timens_offsets.
pub fn settime(offset: i64, clk_id: i32) -> ProcResult {
    let buf = format!("{clk_id} {offset} 0");
    let fd = unsafe { libc::open(cstr(PATH_PROC_TIMENS_OFFSETS).as_ptr(), libc::O_WRONLY) };
    if fd < 0 {
        return Err((ProcStage::Open, errno()));
    }
    let r = write_all(fd, buf.as_bytes());
    unsafe { libc::close(fd) };
    r.map_err(|e| (ProcStage::Write, e))
}

/// `eventfd(0,0)` + fork; child blocks reading 8 bytes == PIPE_SYNC_BYTE.
/// Returns (child_pid, fd) to the parent.
pub fn fork_and_wait() -> Result<(i32, i32), i32> {
    let fd = unsafe { libc::eventfd(0, 0) };
    if fd < 0 {
        return Err(errno());
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(errno());
    }
    if pid == 0 {
        // child: read sync byte
        let mut ch: u64 = 0;
        let r = unsafe { libc::read(fd, &mut ch as *mut u64 as *mut libc::c_void, 8) };
        if r != 8 || ch != PIPE_SYNC_BYTE {
            std::process::exit(1);
        }
        unsafe { libc::close(fd) };
    }
    Ok((pid, fd))
}

/// `sync_with_child` — signal child to continue, then wait for it.
/// Exits the process if the child exits nonzero.
pub fn sync_with_child(pid: i32, fd: i32) {
    let ch: u64 = PIPE_SYNC_BYTE;
    let _ = write_all(fd, unsafe {
        std::slice::from_raw_parts(&ch as *const u64 as *const u8, 8)
    });
    unsafe { libc::close(fd) };
    waitchild(pid);
}

/// `waitchild` — waitpid loop; exit(same code) on nonzero child exit.
pub fn waitchild(pid: i32) {
    loop {
        let mut status: i32 = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            let e = errno();
            if e == libc::EINTR {
                continue;
            }
            std::process::exit(1);
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) != 0 {
            std::process::exit(libc::WEXITSTATUS(status));
        }
        return;
    }
}

/// `get_mnt_ino` — st_ino of /proc/<pid>/ns/mnt.
pub fn get_mnt_ino(pid: i32) -> Result<u64, i32> {
    let path = format!("/proc/{pid}/ns/mnt");
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::stat(cstr(&path).as_ptr(), &mut st) != 0 {
            return Err(errno());
        }
        Ok(st.st_ino as u64)
    }
}

/// `bind_ns_files` — bind-mount each targeted ns file to its target.
/// On failure returns (src, target, errno) for the "mount %s on %s failed" message.
pub fn bind_ns_files(pid: i32, nss: &mut [NsTarget]) -> Result<(), (String, String, i32)> {
    for ns in nss.iter_mut() {
        let Some(target) = ns.target.clone() else {
            continue;
        };
        let src = format!("/proc/{pid}/{}", ns.name);
        let r = unsafe {
            libc::mount(
                cstr(&src).as_ptr(),
                cstr(&target).as_ptr(),
                std::ptr::null(),
                MS_BIND as libc::c_ulong,
                std::ptr::null(),
            )
        };
        if r != 0 {
            return Err((src, target, errno()));
        }
    }
    Ok(())
}

/// `ul_strtou64` — strtoimax-then-strtoumax base-10 parse.
/// Returns Ok(value), or Err(ERANGE)/Err(EINVAL) mirroring the C rc.
pub fn ul_strtou64(s: &str) -> Result<u64, i32> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(libc::EINVAL);
    }
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut val: u64 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        let d = (b[i] - b'0') as u64;
        val = match val.checked_mul(10).and_then(|v| v.checked_add(d)) {
            Some(v) => v,
            None => {
                overflow = true;
                u64::MAX
            }
        };
        i += 1;
    }
    if i == start {
        // no digits: strtoimax leaves end==str → EINVAL (unless sign made tmp<0,
        // impossible without digits)
        return Err(libc::EINVAL);
    }
    if neg && val != 0 {
        // strtoimax returned a negative value → ERANGE (checked before EINVAL)
        return Err(libc::ERANGE);
    }
    if overflow {
        return Err(libc::ERANGE);
    }
    if i != b.len() {
        return Err(libc::EINVAL);
    }
    Ok(val)
}

/// `cap_last_cap` — read /proc/sys/kernel/cap_last_cap (fallback 40).
pub fn cap_last_cap() -> i32 {
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap") {
        if let Ok(v) = s.trim().parse::<i32>() {
            return v;
        }
    }
    40
}

/// `cap_permitted_to_ambient` — raise every effective cap to ambient.
pub fn cap_permitted_to_ambient() -> Result<(), i32> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;
    const LINUX_CAPABILITY_U32S_3: usize = 2;
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); LINUX_CAPABILITY_U32S_3];
    let r = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapHeader,
            data.as_mut_ptr(),
        )
    };
    if r != 0 {
        return Err(errno());
    }
    // inheritable = permitted
    data[0].inheritable = data[0].permitted;
    data[1].inheritable = data[1].permitted;
    let r = unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if r != 0 {
        return Err(errno());
    }
    let effective: u64 = ((data[1].effective as u64) << 32) | data[0].effective as u64;
    let last = cap_last_cap() as u64;
    for cap in 0..64u64 {
        if cap > last {
            continue;
        }
        if effective & (1u64 << cap) != 0 {
            let r =
                unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, cap, 0, 0) };
            if r != 0 {
                return Err(errno());
            }
        }
    }
    Ok(())
}

/// `load_interp` — write interp definition to binfmt_misc/register.
pub fn load_interp(binfmt_mnt: &str, interp: &str) -> Result<(), i32> {
    let dirfd = unsafe { libc::open(cstr(binfmt_mnt).as_ptr(), libc::O_PATH | libc::O_DIRECTORY) };
    if dirfd < 0 {
        return Err(errno());
    }
    let fd = unsafe { libc::openat(dirfd, c"register".as_ptr(), libc::O_WRONLY) };
    unsafe { libc::close(dirfd) };
    if fd < 0 {
        return Err(errno());
    }
    let r = write_all(fd, interp.as_bytes());
    unsafe { libc::close(fd) };
    r
}

/// `exec_shell` — $SHELL or /bin/sh with "-basename" argv0.
pub fn exec_shell() -> Result<std::convert::Infallible, i32> {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    let base = shell.rsplit('/').next().unwrap_or(&shell);
    let arg0 = format!("-{base}");
    crate::exec_cstr(&shell, &[&arg0])
}

/// execvp with CString argv — Err(errno), never returns on success.
pub fn exec_cstr(file: &str, args: &[&str]) -> Result<std::convert::Infallible, i32> {
    use std::ffi::CString;
    let c_file = CString::new(file).unwrap_or_default();
    let c_args: Vec<CString> = args
        .iter()
        .map(|s| CString::new(*s).unwrap_or_default())
        .collect();
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    unsafe {
        libc::execvp(c_file.as_ptr(), argv.as_ptr());
    }
    Err(errno())
}

/// `errexec`-style exit: ENOENT→127 else 126, prog-prefixed.
pub fn errexec_prog(prog: &str, file: &str, e: i32) -> ! {
    let rc = if e == libc::ENOENT { 127 } else { 126 };
    let mut se = std::io::stderr().lock();
    let _ = writeln!(se, "{prog}: failed to execute {file}: {}", errno_str(e));
    std::process::exit(rc);
}

/// errno helpers.
pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Bare strerror text.
pub fn errno_str(e: i32) -> String {
    if e == 0 {
        return String::new();
    }
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            return format!("Unknown error {e}");
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setgroups_parse() {
        assert_eq!(setgroups_str2id("deny"), Some(SetgroupsCmd::Deny));
        assert_eq!(setgroups_str2id("allow"), Some(SetgroupsCmd::Allow));
        assert_eq!(setgroups_str2id("x"), None);
    }

    #[test]
    fn propagation_parse() {
        assert_eq!(parse_propagation("slave"), Some(MS_REC | MS_SLAVE));
        assert_eq!(parse_propagation("private"), Some(MS_REC | MS_PRIVATE));
        assert_eq!(parse_propagation("shared"), Some(MS_REC | MS_SHARED));
        assert_eq!(parse_propagation("unchanged"), Some(0));
        assert_eq!(parse_propagation("bogus"), None);
    }

    #[test]
    fn map_range_colon_and_comma() {
        let m = get_map_range("1:2:3").unwrap();
        assert_eq!((m.inner, m.outer, m.count), (1, 2, 3));
        // comma form swaps inner/outer
        let m = get_map_range("1,2,3").unwrap();
        assert_eq!((m.inner, m.outer, m.count), (2, 1, 3));
        assert!(get_map_range("bogus").is_none());
        assert!(get_map_range("1:2").is_none());
    }

    #[test]
    fn ul_strtou64_cases() {
        assert_eq!(ul_strtou64("42"), Ok(42));
        assert_eq!(ul_strtou64("+5"), Ok(5));
        assert_eq!(ul_strtou64("  7"), Ok(7));
        assert_eq!(ul_strtou64("-0"), Ok(0));
        assert_eq!(ul_strtou64("-1"), Err(libc::ERANGE));
        assert_eq!(ul_strtou64("99999999999999999999"), Err(libc::ERANGE));
        assert_eq!(ul_strtou64("5x"), Err(libc::EINVAL));
        assert_eq!(ul_strtou64(""), Err(libc::EINVAL));
        assert_eq!(ul_strtou64("-x"), Err(libc::EINVAL));
        assert_eq!(ul_strtou64("-1x"), Err(libc::ERANGE));
        assert_eq!(ul_strtou64("0x10"), Err(libc::EINVAL));
    }

    #[test]
    fn add_single_map_range_basic() {
        // empty chain + valid inner → single entry {inner, outer, 1}
        let mut ch: MapChain = Vec::new();
        add_single_map_range(&mut ch, 1000, 0);
        assert_eq!(ch.len(), 1);
        assert_eq!((ch[0].inner, ch[0].outer, ch[0].count), (0, 1000, 1));
        // inner == -1 (u32::MAX) → no insertion
        let mut ch2: MapChain = Vec::new();
        add_single_map_range(&mut ch2, 1000, -1);
        assert!(ch2.is_empty());
    }

    #[test]
    fn is_fixed_interp() {
        assert!(is_fixed("/proc/x:F"));
        assert!(!is_fixed("/proc/x"));
        assert!(!is_fixed("plain"));
    }
}
