# 05 — Public 14.04 repo: what they have that we did not

Reference: <https://github.com/idntusemodz/14.04-Webkit-Testing>

At the time of writing the repository was **ahead of our local snapshot**:
latest commits pushed 2026-12-13 ~16:18Z.

| Commit | Message |
|---|---|
| `33240ef` | `research: dmem direct-map windows decoded (0x278f80 phys->VA translator); 0xc0408013 inserts a page-less object so no physmap; only 0x80188008 vtable unresolved` |
| `4e257fc` | `research: p35 MEASURED - dmem ioctl dispatch reachable (bad=e22), gate3 asymmetry proven on hardware; handlers scoped to caller object, no primitive yet` |
| `b5921fe` | `research: device d_ioctl audit - five allowlisted nodes closed, dmem0 the one live surface (gate3 asymmetry); p35 reachability probe` |

Tree SHA: `067dd3d9dd22a455960466d2ecee1bb9fd659ebd`.

## What they have

### 1. The corrected device-ioctl map

`FINDING_1404_device_ioctl_lane_live.md` overturns the earlier “/dev is
closed” conclusion:

- `open()` and `ioctl()` were never tested before; only `read()`/`mmap()`.
- `dmem0` and `dce` open O_RDWR from the browser.
- The credential gate is a **denylist of two types**, not an allowlist.
- The full triage covers 105 cdevsw entries; 31 take user copies; six are
  reachable (`dipsw random urandom dmem0 dce rng`).
- `random`/`urandom` and `rng` are clean; `dipsw` fixed `0x20 ×3`; `dmem0`
  and `dce` are the live dispatch surfaces.

### 2. The dmem command map and helpers

- Full command table (19 live paths), T1/T2 jump tables, `0x377f90` /
  `0x3781d0`.
- `0x80188008` identified as the only command with an arbitrary offset and an
  unresolved vtable `[[0x1a21b70]+0x30]`.

### 3. The direct-map decoder `0x278f80`

- Four physical windows with VA bases
  `{0x2000000000, 0x2500000000, 0x2600000000, 0x3000000000}`.
- `0x278320` only acts on the caller's own dmem object; foreign/absent object
  → `ENOENT` (`q17=e2`).
- `0xc0408013` inserts a fresh page-less object; `0x3781d0` needs an existing
  page list, so **no physmap** from the pair.

### 4. The cdev/kqueue lifetime audit

- 105 cdevsw entries, 13 slots each.
- Exactly one handler changed from real to stub between 14.02 and 14.04:
  `apm d_close`.
- 15 devices with a real `d_kqfilter` + `d_close` were disassembled; only
  `apm` had “knote stores the object + close frees it without detaching the
  knlist”. All others are safe or never store the pointer.
- `apm_free_clone` remains orphaned at `ca7cd1f0`.

This is stronger than our earlier partial conclusion and is why the
`close`+`kevent` race is not worth more console loads.

### 5. A probe orchestration in one load

The public `afterglow=probe` run prints (host prefix `AG`):

- `PROOF-OK` tables for kpatch/payload, firmware derivation, module bases,
  gadget table, syscall stub page.
- Device probe: clones/units per node, caps, IDs (raw + XOR views), mmap,
  open, dmem, dctx, flip, dmioctl, ungated syscalls, census, `sys
  present/absent`, libkernel base via gadget shape, CPU pin, timing window,
  UD count.
- Final verdict: `BLOCKED no clone device opens with per-open numbered
  units`.

The red `exploit failed - please retry` at the end is the 45 s watchdog, not
a probe failure. The probe completed.

### 6. p15 dce context probe (documented, not in the public JS)

`research/PROBE_p15_dce_ctx.md` gives the exact code for
`0xc0588212`:

```
mode 0 create, 1 destroy, 2 query
id 0x10 (must be a multiple of 0x10)
create writes two handles at data+8 and data+0x10
create can sleep on dceffmmi up to ~1 s
```

Hardware result: clean (`dup=e16`, `d1=0x0`, `d2=e22`, `r1=0x0`).

The public `probe/afterglow-g.js` (214,935 B) does **not** contain `dctx` or
`0x80188008`; those come from the research docs and the author's local build.

### 7. Extra framework and payloads

- `wobkot_local/` — a vendored exploit framework (`kernel.js`, `lapse.js`,
  `impl.js`, `thread.js`, `userland.js`, `probe.js`,
  `payload_1404.bin` 293 KB).
- `kern_exploit_sc.py` (33 KB) — kernel shellcode generator.
- `exploit_gen2.py`, `gen_bruteforce.py`, `brute_listener.py`,
  `diag_exploit.py`.
- `sp_hx_krw.js`, `sp_hx_tables.js`.
- `hen1404.bin` 515,328 B, SHA-256
  `345f559871cde914b8d95c99f823708e9d86f792dcb8141424b14a09911e4d46`,
  `patchset-1404.bin` 655 B.
- `README_1404_STATUS.md`: 15/15 kernel patches verified, HEN rebuilt and
  statically verified, **not run on 14.04 hardware** as of that document.

## What we have that they do not

| Item | Detail |
|---|---|
| `race-close` harness | `thr_new` + `close` + `kevent`, with stack parking and live step logs; observed the WebProcess stall/timeout, not a kernel panic |
| Curated `mutate` results | 12 syscalls with exact errno/rv on 14.04 hardware |
| Independent dump verification | `verify_kern1404.py` 15/15 + 2/2 HEN hooks on our copy |
| Local one-load probe pages | `probe-dce.html` with `dmem-ioctl` and `dce-ctx`, ready to reproduce p18/p15 |

Their public repo also contains a verified patch table and the same dump hash,
so the dump work is not unique to us; the race data and the curated mutate
table are.

## Bottom line

They are ahead on **device-ioctl research and offline decoding**, and they
consolidated the probe into one load. Neither side has working kernel R/W on
14.04. Their own latest verdict is “no primitive yet”; the only open candidate
is `0x80188008`.

## Corrections from our dump (2026-12-13)

The public note's `0x80188008` description is not exact for this build:

| Public note | Our dump |
|---|---|
| global `0x1a21b70` is zero | actual global `0x1a5a170` = `0xffffffffcc144220` |
| `+0x30` unresolved | `+0x30` = `0xffffffffcab5f480` → `0x4d0ac0` (`gc/vm.c`) |
| 2 MB alignment | 16 KB (`0x3fff`) |
| zero reaches the vtable | zero fails the region check before the vtable |

`0x4d0ac0` computes page indices, locks, and writes GC window tables at
`+0x14b0`/`+0x14c0`; it does not call `vm_map`, `pmap`, `copyin/out` or
`memcpy`, and does not write the user buffer. It is not the primitive.

## What to port

1. `dmem-ioctl` safe subset (already ported; p18, measured on our unit).
2. `dce-ctx` p15 lifecycle (already ported; p15 code from the doc, measured).
3. The corrected `0x80188008` model (GC window setter; do not fire a valid
   offset).
4. The direct-map `0x278f80` model into our offline notes and, if possible,
   into a read-only reachability test.
5. The remaining dmem commands into the same offline disassembly pipeline.
