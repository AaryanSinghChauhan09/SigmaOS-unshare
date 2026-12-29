# STATUS — SigmaOS-SigmaOS-unshare

## Maturity

Beta — implemented, tested, oracle-verified.

## What works

- All eight namespace flags with optional per-namespace bind
  targets (`ns/user`, `ns/cgroup`, `ns/ipc`, `ns/uts`, `ns/net`,
  `ns/pid_for_children`, `ns/mnt`, `ns/time_for_children`),
  persistent-bind fork helper with `get_mnt_ino` re-check.
- Full uid/gid mapping surface: single ids (`--map-user`,
  `--map-group`, `-r`, `-c`), explicit ranges in both
  `inner:outer:count` and `outer,inner,count` forms,
  `--map-users/--map-groups` `auto`/`subids`/`all` (reads
  `/etc/subuid`, `/etc/subgid`, `/proc/self/{u,g}id_map`),
  `--map-auto`, `--map-subids`, `--owner`.
- `add_single_map_range` overlap hole-punching ported exactly.
- `newuidmap`/`newgidmap` exec path (with the double-fork when both
  maps are present) and root `map_ids_internal` path; staged
  open/write error reporting matching `cannot open`/`write failed`/
  `failed to open`/`failed to write`/`too large for kernel 4k
  limit` messages.
- `--setgroups allow|deny` (ENOENT-tolerant), `--keep-caps`
  (permitted→ambient), `--propagation`, `--mount-proc`,
  `--mount-binfmt`, `--load-interp`, `--root`, `--wd`,
  `--monotonic`/`--boottime` timens offsets, `--fork`,
  `--kill-child` (signame parsing, PDEATHSIG + pidfd poll),
  `setuid`/`setgid` forcing, `$SHELL`/`-name` exec fallback.

## Verification

- 6 lib + 17 CLI tests green; clippy `-D warnings` + fmt clean.
- **91-invocation differential vs util-linux unshare**
  (Ubuntu 2.41.3-3ubuntu2.4): stdout/stderr/rc byte-identical —
  including live userns effects (`-r id -u` → 0), getopt
  diagnostics with raw argv[0], `--owner` failure ordering, and
  numeric-truncating `--map-user`/`--map-group` semantics.

## Known limits

- `--map-users=all`/external mapper paths verified only to the
  `newuidmap`-absent failure (rc 127); hosts with uidmap installed
  exercise the same exec path.
- Persistent-namespace binds and most non-userns types need
  privileges; error paths verified, success paths not.
- `setgroups`/`setgid`/`setuid` owner drops require CAP_SETUID —
  unprivileged `--owner` fails at `setgroups failed` like the
  reference.
