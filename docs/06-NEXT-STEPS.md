# 06 — Next steps

Priority order. Each step has a stop condition so the console is not burned
for nothing.

## P0 — Reproduce the two safe probes (one load each)

**Status 2026-12-13: both passed on our unit.** Keep the procedure for
regression.

1. Reboot the console to clear any hung WebProcess.
2. Open `probe-dce.html`, run **dmem-ioctl** only.
   - Pass: `bad=e22 q2=0x0 q15=0x0 q17=e2`.
   - Fail: `bad` is `e25` (ENOTTY) or the open fails → the dump and the live
     kernel differ; stop and re-check the offsets.
3. Reboot the browser, run **dce-ctx**.
   - Pass: `q0=e22 d0=e22 bi=e22 bm=e22 new=0x0 … dup=e16 d1=0x0 d2=e22
     r1=0x0 d3=0x0`.
   - **Stop immediately if `d2=0x0`** (double free) or if the page hangs right
     after `new`. Record the last `dcectx` tag.
4. Capture `out=` from `new`. If it looks like a kernel pointer
   (`0xffff…`), it is an **infoleak**; save the exact bytes.

## P1 — Verify the dmem map on our own dump

Offline, read-only:

- Confirm `d_ioctl` at `0xffffffffca90c320` and its gates
  (`0x3b36f0`, `0x3b3730`, `0x3b3270`).
- Re-derive T1 `0x7c2f5c` and T2 `0x7c2f4c` with `target = table_base + rel`.
- Confirm `0x377f90` / `0x3781d0` / `0x278f80` and the four VA bases.
- Write the expected `q2/q15/q17` return values into a table and compare with
  the hardware run.

## P2 — `0x80188008`: resolved, do not run

Offline disassembly of `0x284548` and the resolved vtable shows:

- `[data+0x00]` = `offset`: 16 KB aligned, kernel VA in
  `[0x1000000000, 0xfc00000000)`.
- `[data+0x08]` = `size`: 16 KB aligned, non-negative, `offset+size ≤
  0xfc00000000`.
- `[data+0x10]` = `mode`: 0..2.
- call `[[0x1a5a170]+0x30]` = `0x4d7480` → `0x4d0ac0` in `gc/vm.c`.

`0x4d0ac0` computes page indices, takes locks, writes the GC window tables at
`+0x14b0`/`+0x14c0`, unlocks. It does **not** call `vm_map`, `pmap`,
`copyin`, `copyout` or `memcpy`, and does not write the user buffer.

A zeroed buffer fails the region check before the vtable; `offset = 1` fails
the 16 KB alignment. The recognition test is unnecessary. **Do not fire a
valid offset.**

## P3 — Remaining dmem commands: done (negative)

All paths were disassembled and classified in `03-DMEM0-IOCTL.md`. Result:

- range/tree management on the caller's dmem object (`0xc0208016`,
  `0x80288012`, `0xc018800d/e/f`, `0xc0288000`, `0xc0288010`);
- GC window table writes (`0x80188008`, `0xc018800c`);
- name/id lookup with a fixed `0x20`-byte copy (`0xc0388014`);
- TLB flush via `invlpg` (`0x2000800b`);
- page-less object creation (`0xc0408013`) and page backing for an existing
  object (`0x80108017`).

No decoded command performs `copyin`, `copyout` or `memcpy` with a
user-controlled kernel address, and none inserts attacker-chosen physical
pages. **The dmem0 lane is closed for CPU kread/kwrite.**

The only thread left is `0xc0288010` + `0x277800`: a user VA in
`[0x1000000000, 0x2000000000)` is inserted into the caller's dmem object. It
matters only if the object's pages can be backed by that VA.

## P4 — Non-device lifetime / GC / CVE: static search exhausted

0. **Generic kqueue filters** (`09-KQUEUE-FILTERS.md`): table mapped at
   `0x1a31150`; PROC and AIO are closed; custom filters are global/fd-backed
   with no per-object dangle. **Exhausted.** `poll`/`select` vs `close`
   (`poll-late`, p50) was tested: the close lands inside the poll window and
   the kernel returns POLLNVAL with no crash; **closed**.
1. **Non-device candidates**: `jitshm` is a leak, `physhm` is cred-gated with
   panic stubs, `uipc` and `aio2` are clean (public findings).
2. **GC/GPU**: no reachable consumer. `gbase` is not openable, `dmem0 mmap`
   is `EPERM`, and the GC window write has no GPU submission path.
3. **CVE replay** (`10-CVE-REPLAY.md`): CVE-2020-7457 patched; `netcontrol`
   needs a real credential change and the 13.52 event namespace is exhausted;
   the 2026 SAs are blocked or absent.
4. **`0xc0288010` + `0x277800`**: object-scoped; no attacker-chosen page
   backing.

**Conclusion:** a 14.04 port needs a genuinely new kernel bug (with a new
trigger) or a privileged entry point (BD-J). The static replay/re-target space
is exhausted with the current evidence.

## P5 — HEN path (only after a kernel primitive)

`hen1404.bin` (515,328 B, SHA-256 `345f5598…e4d46`) is built and statically
verified, but the 14.04 path is **not run on hardware** per the public status
doc. The kernel patch table is 15/15 and the HEN hook sites 2/2 against the
dump. This path cannot substitute for the missing kernel RIP stage.

## Do not do

- Do not re-run the `close`+`kevent` race. The cdev lifetime lane is closed
  (105 cdevsw, only `apm`, and `apm d_close` is a stub). The observed stall is
  the WebProcess memory ceiling, not a panic.
- Do not fire `0x80188008` with a valid (16 KB-aligned, in-range) offset; it
  programs a GC window, not a memory primitive.
- Do not replay CVE-2020-7457 or the `netcontrol` ucred triple-free; both are
  patched or require a credential change at uid=1.
- Do not substitute `hen1402_184.bin` on 14.04.
- Do not use the in-page reload after a failure; close the browser.
- Do not accept firmware updates on either console.

## Test matrix

| Test | Artifact | Safe? | Expected |
|---|---|---|---|
| dmem dispatch | `dmem-ioctl` | yes | `bad=e22 q2=0x0 q15=0x0 q17=e2` |
| dce ctx lifecycle | `dce-ctx` | yes | clean p15 sequence |
| `0x80188008` | dump + disasm | n/a | resolved to GC `vm.c` window setter; not a primitive |
| remaining dmem commands | dump + disasm | yes | done: object-scoped; no copy/page insert |
| kernel RIP | — | not available | — |
