# 09 — kqueue filter lifetimes (new lane)

Status: **offline audit in progress.** This lane is not covered by the public
105-cdev audit: it is about the generic `kqueue` filters (proc, AIO, vnode,
custom Sony filters), not cdev `d_kqfilter`.

## How the table was found

The live dump has `sysent` relocated, so syscall handlers are readable:

| Syscall | Handler (VA) | File offset |
|---|---|---|
| `kqueue` (362) | `0xffffffffca76cf20` | `0xe4f20` |
| `kevent` (363) | `0xffffffffca76d420` | `0xe5420` |
| `jitshm_create` (533) | `0xffffffffca78eed0` | `0xf0ed0` |

`kevent` calls `0xe56b0`; registration is `0xe4760`. Registration indexes
`sysfilt_ops` by `~filter`:

```
table = file 0x1a31150
entry = 16 bytes: { struct filterops *fops; uint64_t refcount; }
filter -1 -> idx 0, filter -2 -> idx 1, ...
```

The table has **24 entries** (PS4 adds custom filters beyond FreeBSD's nine).
Each `fops` struct is `{ int f_isfd; int f_flags; attach; detach; event; }`.

## Key filters

| idx | filter | attach | detach | event | object / knlist |
|---|---|---|---|---|---|
| 2 | `-3` AIO | `0x21f00` | `0x21f40` | `0x21f80` | object at `kn+0x60`, knlist `obj+0x70` |
| 4 | `-5` PROC | `0xe7ec0` | `0xe80f0` | `0xe81a0` | `proc` at `kn+0x60`, `p_klist` at `p+0x9b0` |
| 6 | `-7` TIMER | `0xe8210` | `0xe8310` | `0xe8350` | callout |
| 10 | `-11` SIGNAL | `0xe8450` | `0xe8470` | `0xe8480` | process signal list |
| 11 | `-12` USER | `0xe8580` | `0xe86e0` | `0xe7730` | user event |
| 12 | `-13` custom | `0x50e090` | `0x50e160` | `0x50e210` | per-object |
| 13 | `-14` custom (GC zone) | `0x4df9c0` | `0x4dfad0` | `0x4dfaf0` | global knlist |
| 17 | `-18` custom (isfd=1) | `0x5cfdc0` | `0x5cfed0` | `0x5cfef0` | fd-backed |
| 20 | `-21` custom (isfd=1) | `0x4e13a0` | `0x4e1450` | `0x4e1480` | fd-backed |
| 21 | `-22` custom (isfd=1) | `0x4e61d0` | `0x4e6240` | `0x4e6260` | fd-backed |

## PROC (`-5`): no process reference

Attach `0xe7ec0`:

```
pid = kn[0x30]
p = pfind(pid)                       ; 0xea40
if (p == NULL) { ... }
p_cansignal(curthread, p)            ; 0x391a80
kn[0x60] = p                         ; kn_hook = proc
kn_status |= 0x20
knlist_add(&p->p_klist, kn, 0)       ; p+0x9b0
```

Detach `0xe80f0`:

```
p = kn[0x60]
lock(p->p_klist.kl_lock)             ; p+0x9d8 through p+0x9b8
remove kn from p->p_klist.kl_list    ; p+0x9b0
unlock
kn[0x10] = 0
kn_status |= 8
kn[0x60] = 0
```

There is **no `proc_hold`/`proc_rele`** on the knote. Safety depends on
`proc_exit` calling `knlist_clear(&p->p_klist, 0)` before the `proc` is freed.

### Check result — PROC is closed

`sys_exit` → `0x205390` (`exit1`) calls:

- `0xe6cc0` (`knlist_clear`) at `0x205f81`, with the proc knlist;
- `0xe6c90` (`knlist_destroy`) at `0x2061ea`.

`knlist_clear` walks the list and detaches each knote before the `proc` is
freed. **PROC is closed** (stock FreeBSD behavior preserved).

## AIO (`-3`): object at `kn+0x60`

Attach `0x21f00`:

```
if (kn_status & 0x2000) {
    obj = kn[0x58]
    kn[0x60] = obj
    knlist_add(obj + 0x70, kn, 0)
}
```

Detach `0x21f40`:

```
obj = kn[0x60]
knlist_remove(obj + 0x70, kn, 0)
```

The object is the AIO request/context. The completion path calls
`knlist_clear(obj+0x70, ...)` at `0x21cf5` and `0x21d65` before the free at
`0x211880`. **AIO is closed** with this static evidence. The public AIO2 audit
reaches the same conclusion for the newer family.

## Custom Sony filters

Filters 12–22 are Sony-specific. Build strings identify several:

- idx 17: `sys/internal/modules/sdma/sdma.c` (Sony DMA), fd-backed.
- idx 21: `sys/internal/modules/dbggc/dbggc.c` (debug GC), fd-backed.
- idx 22: `sys/freebsd/sys/kern/orbis_cpumode.c`.
- idx 18: REGMGR (`[REGMGR]` strings).

Attach/detach behavior:

- The fd-backed ones (12, 17, 20, 21) call `knlist_add` (`0xe6a00`) and
  their detach calls `knlist_remove` (`0xe6a80`).
- **SDMA (idx 17)** uses a **global knlist** at `0x204eb8f`, not a per-object
  list. The attach validates the object at `kn+0x60`, but the event function
  (`0x5cfef0`) uses only knote state (`kn+0x30`, `kn+0x58`, `kn+0x40`), not the
  object pointer. A freed object leaves a stale `kn+0x60`, but the event path
  does not dereference it.
- **idx 13** also uses a global knlist (`rip+0x1ef5efb`).

No per-object “free while linked” pattern was found in the custom pairs
inspected.

## Status

- PROC: **closed** (`exit1` clears/destroys the proc knlist).
- AIO: **closed** (completion clears `obj+0x70` before free).
- Custom filters: **SDMA/dbggc/cpumode/REGMGR identified**; global knlist or
  fd-backed, no per-object dangle found in the inspected pairs.
- The generic kqueue-filter lane is **exhausted** for the free-while-linked
  shape with the current evidence.

## poll/select selfd (CVE-2026-45251 class) — tested, negative

One-thread test (`poll-late`, p50): socketpair, helper `thr_new` at
`RTP_PRIO_IDLE` closes `rfd`, main immediately blocks in `poll(209)` with a
500 ms timeout.

```
poll-late post-thr rv=0 e=0
poll-late post-poll rv=1 e=0 revents=2097153   # 0x200001 -> revents=0x20
poll-late done {"iter":1,"poll":1,"thr":1}
```

`revents=0x20` is **POLLNVAL**: the close landed inside the poll window and
the kernel returned the invalid-fd result with no crash. The `selfd`/
`seldrain` handling is present on 14.04. `select` returned `EINVAL` because of
the harness ABI (fd_set size), not a kernel result. **Closed.**

## Next offline steps

1. `proc_exit` → `knlist_clear(p+0x9b0)` present? If not, PROC is a candidate.
2. Legacy AIO free path: `knlist_remove(obj+0x70)` before the object free?
3. Identify filters 12–22 by fops and attach behavior; look for a per-object
   pointer stored in the knote and freed without detach.
4. Only after a candidate is proven statically: design a zero-write reachability
   test (create the object, attach the filter, destroy it, `kevent`).
