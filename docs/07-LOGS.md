# 07 — Key log excerpts

Timestamps are from the local server. LAN addresses are redacted. Sequence
numbers (`#0001…`) are assigned by `say()` and survive out-of-order arrival.

## 1. Stub census (our 14.04)

```
[kp] fuzz  start step=18 case=stubs
[kp] fuzz  result {"from":0,"limit":262144,"step":1,"hits":302,"count":298,
     "min":1,"max":677,"unaligned":5,"spinOff":63674,
     "sonyCount":117,"full":true,"missingCount":0,"extraCount":0}
[kp] fuzz  done step=18 case=stubs
```

`missingCount=0` on a full sweep: the loaded libkernel_web exposes every stub
in the offline superset, plus none extra.

## 2. Public probe on 14.04 (reference, idntusemodz page)

```
PROOF-OK kernel-table-present fw=14.04 missing=[]
PROOF-OK kpatch-table-present missing=[]
PROOF-OK payload-table-present missing=[]
PAIR-STATUS state=disabled-promoted=false
PRIMITIVE-OK
AG probe census n=298 hits=302 min=1 max=677 win=0x0..0x40000 (256K)
AG probe census S 217 21 present
AG probe census absent none
AG probe dioctl dce=0 O_RDWR fd=7 cmds=19
AG probe dioctl dmem0 bad=e22 q2=0x0 q15=0x0 q17=e2
AG probe dctx create mode=0 id=0x10 ... created=y
AG probe dctx cq=... dup=16 ... created=y
AG probe BLOCKED no clone device opens with per-open numbered units
exploit failed - please retry (reopen browser)   <- 45 s watchdog, cosmetic
```

The red notice appears after the probe completes; it is not a probe failure.

## 3. `stubs0` after reboot (our 14.04, first heavy load)

```
13:11:17 BOOT-HTML-LOADED /probe/launch.html?...case=stubs&from=0x0&limit=0x40000
13:11:19 [kp] fuzz  stubs missing=[520,529]
13:11:19 [kp] fuzz  start step=18 case=stubs
13:11:25 [kp] fuzz  result {"from":0,"limit":262144,"step":1,"hits":302,
     "count":298,"min":1,"max":677,"unaligned":5,"spinOff":63674,...}
13:11:25 [kp] fuzz  done step=18 case=stubs
```

This established the rule: the chain works on the **first** heavy load after a
reboot.

## 4. `race-close` p43 (64 KB stack)

```
13:15:05 BOOT-HTML-LOADED /probe/launch.html?...case=race-close&n=5...&v=43
13:15:11 [kp] fuzz  start step=19 case=race-close
13:15:17 [kp] race: cen hits=302 count=298 err=- close=1
13:15:17 [kp] race: spin=1 off=63674
13:15:17 [kp] race: i=0 fds=6/7 kq=8
13:18:33 [kp] race: i=0 thr rv=0 e=0 n=1
```

3 min 16 s between `fds` and `thr rv=0`; console still answered ping. The
WebProcess was thrashing, not the kernel.

## 5. `race-close` p44 (fine logs)

```
13:21:20 [kp] race: i=0 fds=6/7 kq=8        #0005
13:21:20 [kp] race: i=0 reg...              #0006
13:21:20 [kp] race: i=0 reg rv=0 e=0        #0007
13:24:23 [kp] race: i=0 thr... mode=0       #0008  (3m03s later)
13:24:23 [kp] race: i=0 thr rv=0 e=0 n=1    #0009
13:24:23 [kp] race: i=0 wait...             #0010
          <- no "kev"
```

The `thr...` marker is logged **before** `thr_new`, so the 3-minute stall is
in the 64 KB `alloc` + stack fill, not in the syscall. `thr_new` then returned
`0` and the `kevent` wait stopped returning. Console ping stayed true: the
WebProcess was thrashing, not the kernel.

## 6. Curated mutate (excerpt)

```
nr=393 sendfile          rv=-1 err=14
nr=141 kqueueex          rv=6
nr=594 dynlib_load_prx   rv=-1 err=22
nr=595 dynlib_unload_prx rv=-1 err=3
nr=596 dynlib_copy_reloc rv=0
nr=649 dynlib_obj_member rv=-1 err=22
nr=600 sandbox_path      rv=-1 err=1
nr=636 set_timezone      rv=-1 err=1
nr=626 opmc_get_hw       rv=-1 err=22
nr=617 set_gpo           rv=0
nr=363 kevent            rv=-1 err=9
nr=455 thr_new           rv=-1 err=22  (garbage args)
```

No freeze, no panic.

## 7. Memory alert (WebProcess)

After several heavy loads in one browser process:

```
memory not available
```

The WebProcess is killed/alerted. Each `launch.html` pins ~137 MB; after 5–9
loads the process is out. Reboot/close the browser; do not reload.

## 7. `dce-ctx` on our unit (2026-12-13, p45)

```
13:35:16 BOOT-HTML-LOADED /probe/launch.html?...case=dce-ctx&v=45
13:35:21 [kp] fuzz  start step=21 case=dce-ctx
13:35:21 [kp] dcectx q0 mode=2 id=0x10
13:35:21 [kp] dcectx q0 e22
...
13:35:21 [kp] dcectx new mode=0 id=0x10
13:35:21 [kp] dcectx new rv=0x0
13:35:21 [kp] dcectx out=00000000000000000000400000000000
13:35:21 [kp] dcectx dup e16
13:35:21 [kp] dcectx q1 rv=0x0
13:35:21 [kp] dcectx d1 rv=0x0
13:35:21 [kp] dcectx d2 e22
13:35:21 [kp] dcectx r1 rv=0x0
13:35:21 [kp] dcectx d3 rv=0x0
13:35:21 [kp] dcectx done q0=e22 d0=e22 bi=e22 bm=e22 new=0x0
             dup=e16 q1=0x0 d1=0x0 d2=e22 r1=0x0 d3=0x0
13:35:21 [kp] fuzz  done step=21 case=dce-ctx
```

Clean: no double free, no leak-looking `out` (second qword `0x4000`).

The `dmem-ioctl` load at 13:35:04 produced no `[kp]` lines (WebKit chain
failed on that load); it needs a fresh-process retry.

## 8. `dmem-ioctl` on our unit (2026-12-13, p45)

```
13:43:15 BOOT-HTML-LOADED /probe/launch.html?...case=dmem-ioctl&v=45
13:43:16 [kp] fuzz  start step=20 case=dmem-ioctl
13:43:16 [kp] dmioctl bad cmd=0xdeadbeef
13:43:16 [kp] dmioctl q2 cmd=0x80108002
13:43:16 [kp] dmioctl q15 cmd=0x80108015
13:43:16 [kp] dmioctl q17 cmd=0x80108017
13:43:16 [kp] dmioctl done bad=e22 q2=0x0 q15=0x0 q17=e2
13:43:16 [kp] fuzz  result {"parts":["bad=e22","q2=0x0","q15=0x0","q17=e2"]}
13:43:16 [kp] fuzz  done step=20 case=dmem-ioctl
```

Dispatch reached; `q17=e2` is the expected `ENOENT` for a foreign/absent dmem
object. This is the baseline needed before touching `0x80188008`.
