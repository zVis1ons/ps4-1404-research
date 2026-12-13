# 04 — Browser harness and measured results

## Delivery

```
PS4 browser
  launch.html?log=1&sync=1&afterglow=fuzz&case=<name>
    -> jb-g.js            (WebKit chain, userland R/W, callAddr)
      -> afterglow-g.js   (fuzz cases, probes, kernel stage)
```

Log lines are sent to `/ag_log` asynchronously (`fetch(..., {keepalive:true})`)
with a sequence number; `/tail` shows them in arrival order. The host also
prints them on screen.

## Memory ceiling

Every `launch.html` load pins about **137 MB** in the WebProcess for the life
of that process. After roughly 5–9 loads the browser shows the “memory not
available” alert or the WebProcess is killed. Practical rule:

- **One heavy load per fresh browser process.**
- `stubs0.html`, `race.html`, `probe-dce.html` are tiny; only the following
  `launch.html` is heavy.
- Do not use the in-page reload after a failure; close the browser instead.

The 45 s `jb-g.js` watchdog prints `exploit failed - please retry (reopen
browser)` when the page goes 45 s without a `mark`. A long probe can finish and
still show that notice — it is cosmetic.

## Cases

| Case | Purpose |
|---|---|
| `stubs` | libkernel syscall-stub census; slices with `from`/`limit` |
| `race-close` | `close` in a `thr_new` thread while the main thread does `kevent` |
| `dmem-ioctl` | p18 safe `/dev/dmem0` ioctl subset |
| `dce-ctx` | p15 `/dev/dce` context lifecycle `0xc0588212` |
| p19 suite | 18 lifecycle/timing cases (AIO, evf, osem, namedobj, blockpool, ucontext, vqall, uevt, thrname, mutate, typefuzz, stubs) |

## Results on 14.04 hardware

### p19 suite

All 18 cases reached `done`. No freeze, no panic. Example highlights:

- `aio-late`: `pair=0`, `fds=4/7`, `submit=0`, `id=98`, `poll=3`
- `evf-lifecycle`: `create=8293`, `set=0`, `clear=0`, `del1=0`, `del2=-1`
- `osem-lifecycle`: `create=16485`, `post=0`, `trywait=0`, `del1=0`, `del2=-1`
- `namedobj-lifecycle`: `create=24677`, `del1=0`, `del2=-1`
- `blockpool-lifecycle`: `open=4`, `map=-1`, `unmap=-1`, `move=-1`
- `ucontext`: `tid=100924`, `get=-1`, `getBad=-1`
- `vqall`: `vq=-1`, `n=0`, `vq1=-1`, `mname=-1`
- `uevt`: `uevt=0`, `utc=0`, `l2u=-1`
- `thrname`: `tid=100924`, `name=0`, `chicken=0`, `cpumode=-1`, `page=-1`, `ps=0`

### Stub census

Full slice `from=0&limit=0x40000`:

```
hits=302  count=298  min=1  max=677  unaligned=5
sonyCount=117
spinOff=63674
```

`spinOff` is the offset of a `EB FE` (`jmp $`) found by the same scan; it is
used to park a raw thread.

### Curated mutate (12 syscalls)

| nr | Call | Result |
|---|---|---|
| 393 | `sendfile` | `EFAULT (14)` |
| 141 | `kqueueex` | `rv=6` |
| 594 | `dynlib_load_prx` | `EINVAL (22)` |
| 595 | `dynlib_unload_prx` | `ESRCH (3)` |
| 596 | `dynlib_copy_relocations` | `rv=0` |
| 649 | `dynlib_get_obj_member` | `EINVAL (22)` |
| 600 | `sandbox_path` | `EPERM (1)` |
| 636 | `set_timezone_info` | `EPERM (1)` |
| 626 | `opmc_get_hw` | `EINVAL (22)` |
| 617 | `set_gpo` | `rv=0` |
| 363 | `kevent` | `EBADF (9)` |
| 455 | `thr_new` | `EINVAL (22)` with garbage args |

No freeze and no panic. `596` and `617` returning 0 did not produce a visible
effect.

## `race-close` design

Goal: reproduce the 14.02 `close(fd)` + `kevent` knote race from JavaScript.

- `socketpair(135)` (proven reachable) or `pipe(42)` fallback.
- `kqueue(362)`, register `EVFILT_READ` on `rfd`.
- `thr_new(455, struct thr_param)` with:
  - `start_routine = close` stub,
  - `arg = rfd`,
  - `stack` filled with the address of the `EB FE` gadget,
  - `stack_size = 0xff00`,
  - `tls` = zeroed 0x20.
- The close stub does `mov eax,6; syscall; ret`; the `ret` lands on `jmp $`,
  so the thread calls `close` and parks instead of returning into garbage.
- Main thread waits in `kevent` with a 5 ms `timespec` (not `NULL`, which
  would block forever).

### Observed

- p41–p43 (64 KB stack): the case reached `fds=6/7 kq=8`, registration
  returned `rv=0`, then `thr_new` returned `rv=0` **after ~3 min 16 s**. The
  WebProcess was thrashing; the console still answered ping. No kernel panic.
- p44 (fine logs): `reg...` → `reg rv=0` at 13:21:20; `thr... mode=0`
  arrived at 13:24:23 (**3 min 03 s later**), then `thr rv=0` and `wait...`
  in the same second, then no `kev`. So the stall is **before `thr_new`**, in
  the 64 KB `alloc` + stack fill under memory pressure; after that the
  `kevent` wait itself stops returning. The process was alive (console ping)
  but thrashing, not a kernel panic.
- Conclusion: the harness is fighting the WebProcess memory ceiling, and the
  lane is closed anyway (`02-LANE-AUDIT.md`). **Stopped.**

## `dmem-ioctl` (new, p45)

Safe subset, zeroed 64-byte buffers:

```
bad 0xdeadbeef  -> EINVAL (e22)   dispatch reached
q2  0x80108002  -> 0x0            region/index check
q15 0x80108015  -> 0x0            same path
q17 0x80108017  -> ENOENT (e2)    object lookup miss
```

**Measured on our 14.04 unit** (2026-12-13 13:43:16, p45):

```
dmioctl done bad=e22 q2=0x0 q15=0x0 q17=e2
```

This matches the public hardware reference exactly. `0x80188008` is
deliberately **not** fired (see `03-DMEM0-IOCTL.md`).

## `dce-ctx` (new, p45)

`0xc0588212`, modes 0/1/2, id `0x10`. **Measured on our 14.04 unit**
(2026-12-13, p45):

```
q0=e22 d0=e22 bi=e22 bm=e22 new=0x0
dup=e16 q1=0x0 d1=0x0 d2=e22 r1=0x0 d3=0x0
out=00000000000000000000400000000000
```

`d2=e22` → one clean free, **no double free**. `out` is not a kernel pointer
(the second written qword is `0x4000`). The page returned `done` in the same
second; create did not need the full 1 s timeout.

The first `dmem-ioctl` attempt at 13:35:04 produced no `[kp]` lines: the
WebKit chain failed on that load (probabilistic heap groom), not the case.
The second heavy load (`dce-ctx`) worked. Retry `dmem-ioctl` on a fresh
process.

A `d2=0x0` would be the double free and must be reported immediately. The p15
hardware run was clean.

## Local URLs

```
http://<pc-ip>:8080/probe/probe-dce.html      dmem-ioctl + dce-ctx
http://<pc-ip>:8080/probe/race.html?v=44      race (stopped)
http://<pc-ip>:8080/tail                      live log
```

## Repeatability notes

- Close/reopen the browser between heavy loads.
- Do not accept updates on either console.
- Keep the server on the LAN only; close port 8080 when done.
