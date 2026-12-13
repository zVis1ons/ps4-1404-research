# Harness changes (p41 → p45)

The main `afterglow-g.js` / `jb-g.js` are AGPL-3.0 derivatives of the public
afterglow project. They are **not** copied here; this file records the exact
local additions so they can be re-applied to a fresh checkout.

## 1. `stubsCase`: find a `jmp $` while scanning

The census reads one qword per byte. The same read is reused to find a
two-byte self-jump, so a raw `thr_new` thread can park instead of returning
into garbage.

```js
let hits = 0, unaligned = 0, spinOff = -1;
for (let o = from; o < end; o += step) {
  const q = c.p.read8(base.add32(o));
  /* ... stub pattern ... */
  if (spinOff < 0) {
    const w0 = q.low >>> 0, w1 = q.hi >>> 0;
    const bs = [w0 & 255, (w0 >>> 8) & 255, (w0 >>> 16) & 255, w0 >>> 24,
      w1 & 255, (w1 >>> 8) & 255, (w1 >>> 16) & 255, w1 >>> 24];
    for (let b = 0; b < 7; b++) {
      if (bs[b] === 0xeb && bs[b + 1] === 0xfe) { spinOff = o + b; break; }
    }
  }
}
res.spinOff = spinOff;
try { if (spinOff >= 0) localStorage.setItem("kfuzzSpin", String(spinOff)); } catch (e) {}
```

## 2. `race-close` (stopped)

The case creates a `thr_new` thread whose entry is the `close` stub and whose
stack is filled with the `jmp $` address. The main thread registers
`EVFILT_READ` and waits with a 5 ms timeout.

Key points:

- `socketpair(135)` is the primary fd source; `pipe(42)` is a fallback.
- `stack_size = 0xff00` (inside the 0x10000 buffer) so the first `ret` lands
  in the filled region.
- `kevent` timeout is a valid `timespec` (5 ms); `NULL` would block forever.
- Live markers: `cen`, `spin`, `fds`, `reg...`, `reg rv`, `thr...`,
  `thr rv`, `wait...`, `kev`.

Observed: `fds=6/7 kq=8`, `reg rv=0`, `thr rv=0` after ~3 min; WebProcess
thrash, no kernel panic. The lane is closed; see `../docs/02-LANE-AUDIT.md`.

## 3. `dmem-ioctl` case (p18 safe subset)

```js
const dmemIoctlCase = function () {
  const res = { parts: [] };
  const c = host();
  const fd = mk.call(S.open, mk.cstr("/dev/dmem0").at, 2, 0).rv;
  if (fd < 0) { res.open = fd; res.openErr = c.errno(); A("dmioctl open e" + res.openErr); return res; }
  const cmds = [[0xdeadbeef, "bad"], [0x80108002, "q2"],
    [0x80108015, "q15"], [0x80108017, "q17"]];
  for (let i = 0; i < cmds.length; i++) {
    const b = alloc(64); b.u8.fill(0);
    A("dmioctl " + cmds[i][1] + " cmd=0x" + cmds[i][0].toString(16));
    const r = mk.call(S.ioctl, fd, cmds[i][0], b.at);
    if (r.rv === -1) res.parts.push(cmds[i][1] + "=e" + (r.err || 0));
    else res.parts.push(cmds[i][1] + "=0x" + (r.rv >>> 0).toString(16));
  }
  mk.close(fd);
  A("dmioctl done " + res.parts.join(" "));
  return res;
};
```

`0x80188008` is deliberately absent. A zeroed buffer is 2 MB-aligned and
would reach the unresolved vtable.

## 4. `dce-ctx` case (p15)

```js
const dceCtxCase = function () {
  const res = { parts: [] };
  const c = host();
  const fd = mk.call(S.open, mk.cstr("/dev/dce").at, 2, 0).rv;
  if (fd < 0) { res.open = fd; res.openErr = c.errno(); A("dcectx open e" + res.openErr); return res; }
  const CMD = 0xc0588212;
  const fire = function (tag, mode, id) {
    const b = alloc(64); b.u8.fill(0);
    b.dv.setUint32(0, mode >>> 0, true);
    b.dv.setUint32(4, id >>> 0, true);
    A("dcectx " + tag + " mode=" + mode + " id=0x" + id.toString(16));
    const r = mk.call(S.ioctl, fd, CMD, b.at);
    if (r.rv === -1) { res.parts.push(tag + "=e" + (r.err || 0)); A("dcectx " + tag + " e" + (r.err || 0)); return null; }
    res.parts.push(tag + "=0x" + (r.rv >>> 0).toString(16));
    A("dcectx " + tag + " rv=0x" + (r.rv >>> 0).toString(16));
    return b;
  };
  fire("q0", 2, 0x10);
  fire("d0", 1, 0x10);
  fire("bi", 0, 0x00);
  fire("bm", 9, 0x10);
  const nb = fire("new", 0, 0x10);
  if (nb) {
    const w = [];
    for (let o = 8; o < 0x18; o += 4) w.push(("00000000" + nb.dv.getUint32(o, true).toString(16)).slice(-8));
    res.out = w.join("");
    A("dcectx out=" + res.out);
    fire("dup", 0, 0x10);
    fire("q1", 2, 0x10);
    fire("d1", 1, 0x10);
    fire("d2", 1, 0x10);
    fire("r1", 0, 0x10);
    fire("d3", 1, 0x10);
  }
  res.created = nb ? 1 : 0;
  mk.close(fd);
  A("dcectx done " + res.parts.join(" "));
  return res;
};
```

Register both in the case list:

```js
{ name: "dmem-ioctl", fn: dmemIoctlCase },
{ name: "dce-ctx",    fn: dceCtxCase },
```

## 5. Launcher

`probe-dce.html` (copied in this folder) links to:

```
launch.html?log=1&sync=1&afterglow=fuzz&case=dmem-ioctl&v=45
launch.html?log=1&sync=1&afterglow=fuzz&case=dce-ctx&v=45
```

## 6. Cache busters

- `launch.html` imports `./jb-g.js?v=1404p45`
- `jb-g.js` imports `./afterglow-g.js?v=1404p45`
- `race.html` links used `v=44` with `retry=0`

## 7. `verify_kern1404.py`

Copied unmodified from the working tree. It is read-only and decompresses the
dump in memory. Run:

```powershell
python -I verify_kern1404.py <path-to-kernel-14.04.bin.gz>
```
