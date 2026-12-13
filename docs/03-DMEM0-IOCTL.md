# 03 — `/dev/dmem0` ioctl: the one live surface

Status: **reachable and decoded offline; no primitive yet.** The only
unresolved command is `0x80188008`.

## Why this lane exists

Earlier notes declared `/dev` closed on 14.04 based on `read()` and `mmap()`
results. `open()` and `ioctl()` were never tested. On hardware:

```
AG probe cap  /dev/dmem0 size=0 open=rw rd=e1  rw=e1
AG probe cap  /dev/dce   size=0 open=rw rd=e13 rw=e13
```

`open=rw` is printed only when the `O_RDWR` open returned a valid fd; `rd=` /
`rw=` are the **mmap** errnos, not open/read. So `dmem0` and `dce` open, and
only `mmap` is refused.

The gate is a denylist, not an allowlist:

```
d_open 0xffffffffca90c280:
  if (0xffffffffcaa3b6f0(cred)) return EPERM;
  return 0xffffffffcaa3b730(cred) != 0;

d_ioctl 0xffffffffca90c320:
  call 0x3b36f0; if set → EPERM
  call 0x3b3730; if set → continue
  third gate 0x2843b7: 0x3b3270(cred) or proc->[0x8a4] == device index
```

A WebKit content process matches neither predicate, so the dispatch runs.
`mmap` additionally checks gate3 (`0x3b35c0`) and returns `EPERM`; the ioctl
path does not call gate3. That is the asymmetry.

## Command map (file offsets)

Binary-search dispatch on `cmd`:

| Command | Path | Shape |
|---|---|---|
| `0xc0208003` | `0x28442c` | table 1 |
| `0xc0288000..1b` | `0x284451` → T1 `0x7c2f5c` | most `EINVAL`; live `0`, `0xf`, `0x10`, `0x1a`, `0x1b` |
| `0xc018800c..f` | `0x2844e3` → T2 `0x7c2f4c` | 4 live targets |
| `0x2000800b` | `0x2848ab` | walks a global region list in `0x4000` steps |
| `0x4008800a` | `0x284989` | per-instance path |
| `0x80108002`, `0x80108015` | `0x2847e9` | checks region index / address range |
| `0x80108017` | `0x2849c0` → tail `0x3781d0` | `(addr=[data], mode=[data+8], prot=[data+0xc])` |
| `0x80188008` | `0x284548` | 16 KB alignment, offset ∈ `[0x1000000000, 0xfc00000000)`, size 16 KB-aligned, mode 0..2, then `call [[0x1a5a170]+0x30]` (GC `vm.c` window set) |
| `0xc010801a` | `0x2845f8` | requires `proc->[0x440]&1`; user qword & mask must be 0 |
| `0xc0208016` | `0x284729` → `0x279f90` | `(2, [data], [data+8], [data+0x10], data+0x18)` |
| `0xc0388014` | `0x28479d` → `0x284e71` | |
| `0xc0408013` | `0x2847bf` → `0x3781a0` | `(data+0x20, data, [data+8], data+0x10, [data+0x18], [data+0x1c])` |
| `0x80288012` | `0x2845dc` → `0x2849e2` → `0x279890` | |
| `0xc028801b/1c` | `0x2844a9` / `0x2844bd` | `0x284f79` / `0x284f83` |

Two jump tables, decoded with `target = table_base + rel` (the code does
`add rax, rcx`):

- T1 `0x7c2f5c`, 28 entries, `cmd = 0xc0288000 + i`.
- T2 `0x7c2f4c`, 4 entries, `cmd = 0xc018800c + i`.

## Handler classification (offline, 2026-12-13)

Every path was disassembled from the dispatcher; the effect is what the code
does, not what the name suggests.

| Path | Entry | Effect | Verdict |
|---|---|---|---|
| `0xc0288000` | `0x28487e` | reads `data[0]`, range check, branches to `0x284e97`/`0x2850da` | dmem range query/map, object-scoped |
| `0xc028800f`, `0xc028801a/b` | `0x28446a` | cred gate `0x3b3270`, command range | privileged dmem op, object-scoped |
| `0xc0288010` | `0x284e97` → `0x285073`/`0x2850f8` → `0x277800` | user address in `[0x1000000000,0x2000000000)` or fixed `0x2000000000`; inserts the range into the caller's dmem object | closest to a mapping; page backing is not user-controlled |
| `0xc018800c` | `0x2844f3` | calls GC vtable `+0x38` (`0x1a5a170`) | GC window set |
| `0xc018800d/e/f` | `0x284c59` / `0x2794c0` / `0x2822a0` | cred gate, per-device RB-tree range map/unmap | object-scoped |
| `0xc0208016` | `0x284729` → `0x279f90` | RB-tree insert/range map, clamps to `0x5000000000` | no copy |
| `0x80288012` | `0x2849e2` → `0x279890` | per-device map/alloc, mode gates | no copy |
| `0xc0388014` | `0x284e71` → `0x378970` | id/name lookup; copies a `0x20`-byte name to the user buffer | metadata leak, not arbitrary memory |
| `0x80108002/15` | `0x2847e9` | region/index check, returns 0 | no mapping |
| `0x80108017` | `0x2849c0` → `0x3781d0` | page-backing for an existing object | requires pages already in the object |
| `0x80188008` | `0x284548` → `0x4d0ac0` | GC window table set | no CPU memory effect |
| `0xc010801a` | `0x2845f8` | requires `proc->[0x440]&1`, per-device table | privileged, object-scoped |
| `0x2000800b` | `0x2848ab` | TLB flush (`invlpg`) over a global range | no memory primitive |
| `0xc0408013` | `0x2847bf` → `0x377f90` | inserts a fresh page-less object | no physmap |
| `0x4008800a` | `0x284989` | global query/branch | no mapping |

**Conclusion:** no decoded command performs `copyin`, `copyout` or `memcpy`
with a user-controlled kernel address, and none inserts attacker-chosen
physical pages into the mapping. The commands manage the caller's dmem object,
GC windows, an RB-tree of ranges, or TLB invalidation. **The dmem0 ioctl lane
is closed for CPU kread/kwrite with the current evidence.**

The only remaining thread is `0xc0288010` with a user address in
`[0x1000000000, 0x2000000000)`: it inserts that range into the caller's dmem
object via `0x277800`. It would only become a primitive if the object's pages
can be backed by that kernel VA, which this audit did not find.

## The two map helpers

`0x3781a0` is a shim: retargets `(a,b,c,d,e,f)` to
`0x377f90(curthread->td_proc, a, b, c, d, e, 0x33)`.

`0x377f90` is a `vm_map_insert` wrapper:

```
r13 = proc; r14d = mode; r12 = ptr to length; rcx = *[rdx]
require r14d <= 0xa
require (*[rdx] & 0x1fffff) == 0          ; 2 MB aligned
malloc(0x102)                             ; M_TEMP
0x43fc10(obj+0xd, name, 0x20)             ; copy object name
0x1fbe30(proc->vm_map, ..., 9)            ; vm_map_insert
0x3034b0(map, start, start+len, obj)      ; vm_map_protect?
0x2ff640(map, start, start+len, 0xb)      ; vm_map_wire?
write back *[r14] = start ; *[r12] = len
```

`0x3781d0` is the page-backing helper:

```
require mode <= 0xa ; (prot & 0xffffffcc) == 0 ; mode==0xa ⇒ (prot & 0x22)==0
vm_map_lookup(proc->vm_map, addr, &entry)
require object type == 9 (dmem) at entry->object
0x3787f0 / 0x378840 / 0x378890             ; index / page-offset math
```

Neither helper takes a copy length from the user; both work in whole 2 MB
objects. That is the natural shape of a dmem mapping API, not a memcpy bug.

## Why `0xc0408013` is not a physmap

`0x377f90` validates `mode <= 0xa`, 2 MB alignment and a flag mask, rejects
GPU-accessible allocations when `disable_razor` is on, allocates a fresh
`0x102` object, copies the name, and calls `vm_map_insert`.

The object it inserts is **fresh and has no page list**. The page-backing
helper `0x3781d0` walks `obj->pages` (`[rbx+0x58]`) and wires pages that are
already in the object. A fresh object has none, so `0xc0408013` +
`0x80108017` cannot manufacture pages from a physical offset. **No physmap
from this pair.**

## Direct-map translator `0x278f80` (new)

Callers of the range function reveal what `addr` means:

```
0x278f80(phys, len, flag):
  for each window base W in {P1, P2, P3, P4} (BSS globals):
      if W <= phys < W + size_W:
          return 0x278320(dev, proc, (phys - W) + VA_BASE, len, flag)
VA_BASE ∈ { 0x2000000000, 0x2500000000, 0x2600000000, 0x3000000000 }
```

There are four **physical windows**, each with its own direct-map VA base.
`0x278320`'s `addr` is a dmem-window VA, not a raw physical address. The
`[0, 0x4fffffffff]` bound in the ioctl covers all four windows, which is why it
looked permissive.

`0x278320` only acts on `vm_map` entries whose `entry->object` is the caller's
own dmem object (found via `0x276030(proc, dmem_table + dev*0x1e0, 0)`). A
foreign or absent object ends the walk with `ENOENT` (r13d = 2) — the
`q17=e2` result.

## `0x80188008` — resolved in the dump (not a memory primitive)

Disassembly of `0x284548` shows the user buffer layout:

| Field | Meaning | Validation |
|---|---|---|
| `[0x00] u64` | `offset` (kernel VA) | low 14 bits zero (16 KB); `(offset - 0x1000000000) >> 34 ≤ 0x3a` |
| `[0x08] u64` | `size` | non-negative; low 14 bits zero; `offset + size ≤ 0xfc00000000` |
| `[0x10] u32` | `mode` | 0..2 |

Then `call [[0x1a5a170]+0x30]`.

The global is `0x1a5a170` (**not** `0x1a21b70`, which is zero); its value is
`0xffffffffcc144220`. `+0x30` is `0xffffffffcab5f480` (file `0x4d7480`), a
thunk to `0x4d0ac0` in `sys/internal/modules/gc/vm.c`.

`0x4d0ac0`:

- validates `edi` (`mode+1`) ≤ 3;
- computes first/last 4 KB page indices from `offset`/`size`;
- takes locks (`0xa3840`, `0x379420`, `0x3795c0`);
- writes the start/end page into global GC window tables at `+0x14b0` and
  `+0x14c0`, plus two arrays indexed by mode;
- unlocks and returns 0.

It does not call `vm_map_insert`, `pmap`, `copyin`, `copyout` or `memcpy`, and
it does not write to the user buffer. It is a **GC (graphics core) window-table
config**, not a physmap/kread primitive.

A zeroed buffer fails the region check before the vtable; `offset = 1` fails
the 16 KB alignment. The public note's "2 MB / zero reaches the vtable /
global is zero" is wrong for this build.

**Verdict:** `0x80188008` is not a CPU memory primitive. It programs a GC
window table; whether the GPU can then access that range is a separate,
uncharacterized side effect. The dmem0 ioctl lane is closed for CPU kread/kwrite
unless another command is found.

## GC/GPU reachability (negative)

`0x80188008` and `0xc018800c` write GC window tables, but no consumer is
reachable from the browser:

- `/dev/gbase` (GPU base) cannot be opened from WebKit (EBADF in the 13.52
  browser sweep; the node is absent/denied here).
- `dmem0 mmap` is `EPERM`; the direct-map window cannot be mapped into the
  process.
- The dmem `0x277800` / `0x2f74f0` paths operate on the caller's dmem object,
  not on a GPU command ring.

The GC window side effect is therefore not a CPU kread/kwrite and has no
reachable GPU submission path from the browser.

## What is proven vs open

Proven:

- `open("/dev/dmem0", O_RDWR)` succeeds from the browser.
- `d_ioctl` passes the same credential gates as `d_open` and runs its
  dispatch.
- The command map above, the two jump tables, and both map helpers.
- `0xc0408013` inserts a page-less object; no physmap from it.
- `0x80188008` resolves to a GC `vm.c` window-table setter; it does not call
  `vm_map`, `pmap`, `copyin/out` or `memcpy`, and does not write the user
  buffer.

Open:

- Whether any other dmem command (`0x2000800b`, `0xc0208016`, `0x80288012`,
  `0xc028801b/1c`, …) can map foreign memory.
- `dce d_ioctl` past the p15 context handler.
