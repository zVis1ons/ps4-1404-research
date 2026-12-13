# 00 — Status, decisions, blockers

Date: 2026-12-13.

## Objective

Get kernel execution on PS4 14.04 from the WebKit/browser entry. The 11.00
console is the control/lab unit. Public 14.04 work (idntusemodz) is tracked as
a reference, not trusted blindly.

## Current state in one paragraph

The WebKit chain and the userland read/write primitive work on 14.04: the
fuzzer reaches `PRIMITIVE-OK`, the libkernel stub census returns `hits=302`,
and `/dev` nodes can be opened and read. The kernel escalation used by the
public 14.02 chain (the `apm` clone UAF + kqueue knote) is gone: on 14.04
`apm d_close` is a no-op stub and the freed clone can never be created. A
device-by-device audit of all 105 `cdevsw` entries found no sibling with the
same `kqfilter`+`close` lifetime shape. The one live, reachable surface is
`/dev/dmem0`'s `d_ioctl`; its command map is decoded. The last candidate,
`0x80188008`, was **resolved offline**: it is a GC (`gc/vm.c`) window-table
setter, not a memory primitive. The rest of the dmem0 commands were then
classified: range/tree management on the caller's dmem object, GC windows, a
name lookup, and a TLB flush; **no CPU kread/kwrite path**. The device-ioctl
lane is closed for CPU with the current evidence. No kernel R/W exists on
14.04 yet.

## Decisions taken

| Decision | Reason |
|---|---|
| Use the 14.04 kernel dump as ground truth | SHA-256 `02a24fef…f3563`; `verify_kern1404.py` 15/15 patches + 2/2 HEN hooks |
| Treat the kqueue/knote lane as closed | `knote_fdclose` byte-identical to 14.02; 105-cdev audit found only `apm` |
| Treat `dce` as a decoy for the UAF shape | only `EVFILT_EMPTY (-13)` accepted; `knlist_add` then always EINVAL; static knlist never walked |
| Correct the “dmem is ENODEV” conclusion | `open(O_RDWR)` and `d_ioctl` were never tested; `dmem0` dispatch is reachable |
| One heavy browser load per fresh process | each `launch.html` pins ~137 MB; 5–9 loads exhaust the WebProcess |
| No blind `0x80188008` | resolved offline to a GC `vm.c` window setter; not a memory primitive |
| Stop the `close`+`kevent` race | lane closed; the harness also thrashes the WebProcess at the 64 KB stack allocation |

## Blockers

1. **No kernel RIP / arbitrary write on 14.04.** This is the missing stage.
2. **No remaining device-ioctl candidate.** `0x80188008` is a GC window
   setter; the other dmem commands are object-scoped or page-less.
3. **WebProcess memory ceiling.** One heavy load per process; the full probe can
   exceed the 45 s watchdog and print a cosmetic “exploit failed”.
4. **No HDMI/BD-RE path in this lab.** BD-J experiments are out of scope.

## Lane summary

| Lane | Verdict | Evidence |
|---|---|---|
| `apm` clone UAF (14.02 chain) | **DEAD** | `apm d_close = caa131c0` (`xor eax,eax; ret`); `apm_free_clone` orphaned at `ca7cd1f0` |
| kqueue/knote UAF in other cdevs | **DEAD** | 105 cdevsw entries; 15 kqfilter candidates; only `apm` had free-without-detach |
| `dce` kqueue filter | **DECOY** | `EVFILT_EMPTY (-13)` only; `knlist_add`; always `EINVAL`; `0x80308217` absent |
| `dce` ioctl context (p15) | **CLEAN on hardware** | `dup=e16`, `d1=0x0`, `d2=e22`, `r1=0x0`; no double free |
| `dce` flip commands (p16) | **probed** | `0x00..0x25`, `c204/c206/c207` with `0xa5a5`; no primitive reported |
| `dmem0` `d_ioctl` | **LIVE, no CPU primitive** | opens O_RDWR; `bad=e22`; dispatch reachable; all decoded paths are object-scoped |
| `dmem0` remaining ioctls | **DEAD (CPU)** | range/tree management, GC windows, name lookup, TLB flush; no `copyin/out` or page insert |
| generic kqueue filters (PROC/AIO/custom) | **DEAD (free-while-linked)** | `sysfilt_ops` 0x1a31150; PROC/AIO clear before free; custom are global/fd-backed; see `09` |
| poll/select selfd vs close | **DEAD** | p50: `poll` returns POLLNVAL while the close lands inside the wait; no crash |
| GC window / GPU side effect | **DEAD (browser)** | `gbase` not openable; `dmem0 mmap` EPERM; no GPU submission path |
| CVE replay / netcontrol | **NEGATIVE** | CVE-2020-7457 patched; netcontrol needs a credential change; 13.52 event namespace exhausted |
| `dmem` physmap via `0xc0408013` | **DEAD** | `0x377f90` inserts a fresh page-less object; `0x3781d0` needs a page list |
| `dmem 0x80188008` | **DEAD** | resolves to `0x4d0ac0` (`gc/vm.c`): GC window-table config, no `vm_map`/`copy` |
| `random`/`urandom`/`rng`/`dipsw` | **closed/clean** | fixed-size ioctls, no user length; `rng` 2 commands, `dipsw` fixed 0x20×3 |
| Sony syscall surface | **mapped** | 302 stubs / 298 unique; present/gated/absent per public map |
| WebKit gadget table | **proven** | 14.04 WebKit body byte-identical to 14.02; 14/14 gadget checks |
| Kernel patch table | **proven offline** | 15/15 + 2/2 HEN hooks against the live dump |
| HEN 14.04 payload | **built, not run** | 515,328 B, SHA-256 `345f5598…e4d46`; hardware-unverified |

## Hardware runs (browser)

| Run | Result |
|---|---|
| `p19` fuzzer, 18 cases | all reached `done`; no freeze/panic |
| `stubs` census | `hits=302`, `count=298`, `sony=117`, `min=1`, `max=677`, `spinOff=63674` |
| `mutate` 12 curated syscalls | see `04-HARNESS.md`; no freeze |
| `race-close` p41–p44 | reached `reg rv=0`; `thr rv=0` after ~3 min; WebProcess thrash; no kernel panic |
| `dmem-ioctl` p45 | `bad=e22 q2=0x0 q15=0x0 q17=e2`; `done` (2026-12-13 13:43) |
| `dce-ctx` p45 | clean p15 sequence, `d2=e22` (no double free); `out` not a kernel pointer (13:35) |
| Public `afterglow=probe` | reached `PRIMITIVE-OK`; final `BLOCKED no clone device…`; red notice = 45 s watchdog |

## Next action

See `06-NEXT-STEPS.md`: reproduce the `dmem0` probe locally (safe subset), then
decide how to characterize `0x80188008` without a blind ring-0 call.
