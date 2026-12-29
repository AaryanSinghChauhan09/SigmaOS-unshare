# SigmaOS-unshare Component Wiki

Run a program with unshared namespaces: user/mount/uts/ipc/net/pid/cgroup/time flags, uid/gid maps (single ids, ranges, subuid/subgid, kernel map, --owner), newuidmap/newgidmap helpers, setgroups, propagation, timens offsets, fork/kill-child (util-linux unshare port)

## Overview

SigmaOS-unshare is a SigmaOS component. **Language:** rust · **Tier:** 1 · **Stability:** beta

**Provides:** `unshare`, `sigmaos-unshare`, `namespace-isolation`

**Depends on:** (none)

**License:** GPL-3.0-or-later · **Maturity:** Implemented

**Test evidence:** cargo test

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** Maintained

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
