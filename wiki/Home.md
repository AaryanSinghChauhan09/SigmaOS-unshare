# SigmaOS-unshare

Run a program with unshared namespaces: user/mount/uts/ipc/net/pid/cgroup/time flags, uid/gid maps (single ids, ranges, subuid/subgid, kernel map, --owner), newuidmap/newgidmap helpers, setgroups, propagation, timens offsets, fork/kill-child (util-linux unshare port)

## Overview

`SigmaOS-unshare` — Run a program with unshared namespaces: user/mount/uts/ipc/net/pid/cgroup/time flags, uid/gid maps (single ids, ranges, subuid/subgid, kernel map, --owner), newuidmap/newgidmap helpers, setgroups, propagation, timens offsets, fork/kill-child (util-linux unshare port). It follows the fleet-wide
engineering principles: single responsibility, fail-fast errors, secure
defaults, AAA-tested code, and SigmaOS identity only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
