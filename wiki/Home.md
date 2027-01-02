# SigmaOS-unshare

Run a program with unshared namespaces: user/mount/uts/ipc/net/pid/cgroup/time CLONE_NEW* flags, uid/gid maps (single ids, ranges, subuid/subgid, kernel map), newuidmap/newgidmap helpers, setgroups, propagation, timens offsets, fork/kill-child (util-linux unshare port)

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `unshare`, `sigmaos-unshare`, `namespace-isolation`
- **Depends on:** none declared
- **Test evidence:** `23 tests green; differential vs util-linux unshare byte-identical stdout/stderr/rc across 91 invocations`
- **Next milestone:** none — flag-complete port

## Overview

`unshare` runs a program with some namespaces unshared from the
parent — a faithful port of util-linux `unshare(1)` (2.41.3-era
semantics incl. `--owner`).

## Usage

```sh
sigmaos-unshare -r id -u          # user namespace, current user → root
sigmaos-unshare -U --map-users=0:0:10 true
sigmaos-unshare --fork --kill-child=9 -r sleep 60
sigmaos-unshare -m --propagation private -- true
```

## Options

Namespace flags: `-m/--mount`, `-u/--uts`, `-i/--ipc`, `-n/--net`,
`-p/--pid`, `-U/--user`, `-C/--cgroup`, `-T/--time` — each accepts an
optional `=<file>` bind target via the long form only.

ID mapping: `-r/--map-root-user`, `-c/--map-current-user`,
`--map-user`, `--map-group`, `--map-auto`, `--map-subids`,
`--map-users`/`--map-groups` (`inner:outer:count` or the swapped
`outer,inner,count` form, plus `auto`/`subids`/`all`),
`--owner <uid>:<gid>`.

Execution: `-f/--fork`, `--kill-child[=<signame>]`, `-S/--setuid`,
`-G/--setgid`, `-R/--root`, `-w/--wd`, `--setgroups allow|deny`,
`--keep-caps`, `--propagation`, `--mount-proc`,
`--mount-binfmt`, `-l/--load-interp`, `--monotonic`, `--boottime`.

## Behaviour notes

- Privileged namespace types (mount/net/pid/…) fail with
  `unshare failed: Operation not permitted` for unprivileged
  callers, exactly like the reference; user-namespace paths are
  fully functional.
- ID maps are written through a forked helper synchronised by an
  `eventfd` (`PIPE_SYNC_BYTE`); non-root mappings exec
  `newuidmap`/`newgidmap`, root writes `/proc/<pid>/{u,g}id_map`
  directly.
- `--owner` folds single-id maps into range chains, drops
  privileges to the owner before `unshare(2)`, and makes the new
  userns owned by that uid/gid.
- `--map-user=<num>` accepts any u64-range number truncated to
  `uid_t` (no passwd entry required); non-numeric values go through
  `getpwnam`, with `failed to parse uid: '<s>'` diagnostics
  (errno suffix only for ERANGE).
- `add_single_map_range` hole-punching/splitting is ported exactly,
  including the `inner == -1` no-insert case.
- `--kill-child` uses `prctl(PR_SET_PDEATHSIG)` + a `pidfd` poll to
  cover the re-parenting race.
- No operands → `execvp($SHELL/-<basename>)` or `/bin/sh`.

## Build & test

```sh
cargo build && cargo test
cargo clippy --all-targets -- -D warnings && cargo fmt --check
```

## See Also

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-unshare)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
