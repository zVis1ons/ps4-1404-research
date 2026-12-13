# 02 — Lane audit

Every lane below was either audited offline against the dump, probed on the
14.04 console, or both. “Closed” means the shape cannot give kernel RIP/R-W;
“open” means the shape is plausible but not yet characterized.

## 1. kqueue / knote UAF (the 14.02 `apm` shape)

The 14.02 chain needs:

1. `open("/dev/apmN")` twice (watched + doomed).
2. `kqueue()` + `kevent(watched)` to store the per-open object pointer in a
   knote.
3. `close(doomed)` → `apmclose` → `destroy_dev_sched` → `free(128-byte obj)`.
4. Refill the freed slot with `setsockopt` bodies; the stale knote is followed
   into attacker bytes and calls through `body->ops`.

On 14.04:

- `apm d_close` is repointed to `caa131c0` (`xor eax,eax; ret`). `close` frees
  nothing, so the hole is never created.
- `apm_free_clone` still exists as dead code at `ca7cd1f0` but has **no
  callers and no pointer references**.
- `knote_fdclose` (`0xe6fe0`) is byte-identical to 14.02. The UAF is in the
  lifetime of the object, not in this function.

A full scan of the 14.04 cdevsw table (105 entries, magic `0x17122009`) was
done: the 14.02 generic stubs `96b9b250` (no-op) and `96b9d060` (ENODEV) map
to `caa131c0` and `caa14fd0`. **Exactly one handler changed from real to stub:
`apm d_close`.** Everything else is unchanged in role or was already a stub.

The 15 devices with a real `d_kqfilter` and a real `d_close` were disassembled
for the same two questions: (a) does the knote store the per-open object
pointer, (b) does close `free()` it without detaching the knlist?

| Device | Knote stores hook | Close frees object | Knlist detached first | Verdict |
|---|---|---|---|---|
| `apm` | yes | yes (14.02 only) | no | **dead in 14.04** (close stubbed) |
| `auditpipe` | yes | yes | yes (`knlist_destroy` at `softc+0x18`) | safe |
| `zlib` | yes | no | n/a | safe |
| `luke` | yes | no | n/a | safe |
| `ttydev` / `ttyconsdev` | yes | no | n/a | safe |
| `deci_tty_cdev` | yes | no | n/a | safe |
| `stdin_dev` | yes | no | n/a | safe |
| `bt` | yes | no | n/a | safe |
| `mbus`, `mbus_av`, `pltauth0/1`, `ctrlp`, `hmd_cmd`, `dce` | no (`kn_hook` stays 0) | n/a | n/a | safe |

**Conclusion: the cdev/kqueue lifetime lane is closed.**

## 2. `/dev/dce`

`dce` was the most promising decoy because it has a real `d_kqfilter` and a
real `d_ioctl`.

- `d_kqfilter` accepts only `EVFILT_EMPTY (-13)`, does `knlist_add`, and
  always returns `EINVAL`. Its static knlist is never walked.
- The `d_ioctl` command `0x80308217` used by some notes does not exist in the
  dispatcher.
- The real dispatcher `0xffffffffcab956a0` has ~17 commands. The p14 table:

| Command | Gated | Handler | Notes |
|---|---|---|---|
| `0x80088209` | no | `ca76f170` | `kern_event` knlist |
| `0xc0488204` | no | `caba3eb0` | |
| `0xffffffff3fcf7dfd` | no | `caba3eb0` | |
| `0xffffffff3fcf7dfe` | no | `caba3eb0` | |
| `0xffffffff3fcf7e00` | no | `caba3eb0` | |
| `0xffffffff3fcf7e01` | no | `caba3eb0` | |
| `0xffffffff3ffb7df6` | no | `caba3eb0` | |
| `0xffffffff3ffb7df7` | no | `caba3eb0` | |
| `0x80288208` | no | `cab95ab9` | |
| `0xc0a8820c` | no | `cab958fa` | |
| `0xc0588212` | no | `cab9591f` | per-thread context (p15) |
| `0xc004820d` | cred | `cab9b6b0` | rejects before reading buffer |
| `0xc0188213` | cred | `caba2b10` | |
| `0xc020820e` | cred | `cab9c120` | |
| `0xc020820f` | cred | `cab9b960` | |
| `0x40808214` | cred | `caba37d0` | |
| `0x8de88211` | cred | `caba2f20` | |

The credential test is `0xffffffffcaa3b270` (bit 62 of `cred[0x60]`).

### p15: the ungated context handler `0xc0588212`

Buffer layout:

```
[0x00] u32 mode   0 = create, 1 = destroy, 2 = query
[0x04] u32 id     1..0xff, must be a multiple of 0x10 (probe uses 0x10)
[0x08] u64 out    create writes a handle here
[0x10] u64 out    create writes a second handle here
```

Kernel behaviour (`0xffffffffcab9591f`):

- `id > 0xff` or `id & 0xf0 == 0` → `EINVAL`.
- mode 0: `kmalloc(0x630)` + `kmalloc(0x18)`, `sub[0] = 0x40`, prepend to
  `td+0x70`, then `caba3510(td, &ctx[0x10], &ctx[0x18], &ctx[0xc])`. Success
  copies `ctx[0x10]` → `data[8]`, `ctx[0x18]` → `data[0x10]`. Duplicate id →
  free both, `EBUSY`.
- mode 1: unlink, `caba1f50(ctx[0xc], td[0x80])`, `kfree(ctx[0x620])`,
  `kfree(ctx)`. Not found → `EINVAL`.
- mode 2: ring read at `ctx + idx*0x18 + 0x20/0x28/0x30`, advance
  `idx = (idx+1) mod 0x40`, copy three qwords to `data[8..0x18]`.
- `caba3510` sleeps on `dceffmmi` with a 100-tick timeout, so **create can
  block for up to ~1 s**.

Hardware result (p15): `dup=e16`, `d1=0x0`, `d2=e22`, `r1=0x0` — one clean
free, no double free. Clean.

## 3. `/dev/dmem0`

`open(O_RDWR)` succeeds from the browser. `d_open` and `d_ioctl` gate on the
same two credential predicates:

```
d_open:
  if (0xffffffffcaa3b6f0(cred)) return EPERM;   /* cred[0x6f]&0x40 && cred[0x82]&0x80 */
  return 0xffffffffcaa3b730(cred) != 0;         /* cred[0x6f]&0x20 && cred[0x82]&0x40 */

d_ioctl (0xffffffffca90c320):
  call 0x3b36f0; if set → EPERM
  call 0x3b3730; if set → continue
  third gate at 0x2843b7: 0x3b3270(cred) or proc->[0x8a4] == device index
```

This is a **denylist of two credential types**, not an allowlist. A WebKit
content process matches neither, so the open and the dispatch both run.

`mmap` is refused (`EPERM`) by the extra gate3 (`0x3b35c0`), which the ioctl
path does **not** call. That is the asymmetry.

See `03-DMEM0-IOCTL.md` for the full command map.

## 4. Other allowed nodes

The sandbox allows six nodes: `dipsw random urandom dmem0 dce rng`.

| Device | `d_ioctl` | User copies | Verdict |
|---|---|---|---|
| `random` / `urandom` | `0xca84c230` | none (10 instructions) | clean |
| `rng` | `0xcacd1da0` | fixed `0x44` struct | clean |
| `dipsw` | `0xcacde970` | fixed `0x20 ×3` | not fully audited |
| `dmem0` | `0xca90c320` | dispatch to map/copy helpers | **live, see above** |
| `dce` | `0xcab956a0` | none in first `0x800` B | see p15 |

Everything else in the 31-device “takes user copies” list is unreachable: the
sandbox's `open` returns `ENOENT`/`EPERM` before any ioctl.

## 5. Sony syscall surface

The stub census on 14.04: `hits=302`, `count=298`, `min=1`, `max=677`,
`sonyCount=117`, 5 unaligned. Stub presence is necessary but not sufficient:
the syscall can still be gated at the kernel arm.

Public reachability map (idntusemodz probe):

- present/callable: `regm=532`, `jitshm=533`, `jitshm_alias=534`,
  `batch_map=547`, `osem_create=548`, `namedobj_create=549`,
  `dmem_container=585`
- absent: `evf_create=537`, `virtual_query=571`

Our earlier `probeUngated` tests `qmemprot=547`, `vmquery=572`,
`vmtstamp=624`, `bpoolopen=653` with zeroed arguments; they return errno or a
small number, no allocation/mapping.

## 6. What is confirmed dead

- `apm` clone UAF and every sibling cdev with the same shape.
- `dce` kqueue filter as a knote-UAF source.
- `dmem` physmap via `0xc0408013` (page-less object).
- Argument-level kernel writes through the six allowed devices (no user
  length reaches a kernel copy on `random`/`urandom`/`rng`).
