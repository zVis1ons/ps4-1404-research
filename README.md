# PS4 14.04 — Research Notes and Progress

Private research archive for the PS4 14.04 browser→kernel work. This is a
lab notebook, not a jailbreak release. Nothing here is a working 14.04 kernel
exploit yet.

## TL;DR

| Item | State |
|---|---|
| WebKit chain + userland R/W on 14.04 | **WORKS** (census 302, real `/dev` reads, `PRIMITIVE-OK`) |
| Kernel RIP stage (the Afterglow `apm` UAF) | **MISSING** on 14.04: `apm d_close` is a no-op stub |
| cdev/kqueue lifetime lane | **CLOSED** (105 cdevsw entries audited; only `apm` had the shape) |
| `/dev/dmem0` `d_ioctl` | **LIVE**, but no CPU kread/kwrite path found in the offline audit |
| Last candidate | `0x80188008` resolved to a GC `vm.c` window setter (not a memory primitive) |
| `/dev/dce` context lifecycle (p15) | Measured clean on hardware (`dup=e16`, `d1=0`, `d2=e22`) |
| 14.04 kernel patch table | **15/15 verified** against a live dump (offline) |
| HEN 14.04 payload | Built and statically verified; **not run on 14.04 hardware** |
| Public probe verdict | `BLOCKED no clone device opens with per-open numbered units` |

## What this repo is

- A record of the 14.04 investigation: kernel dump verification, cdev/kqueue
  audits, device-ioctl reachability, the browser fuzzer, and every negative
  result that closed a lane.
- A reproducible description of the remaining surface: `/dev/dmem0` ioctl and
  the dmem direct-map windows.

## What this repo is not

- It is not a jailbreak, a payload, or a promise that 14.04 is exploitable.
- It does not contain credentials, private keys, or the 44 MB kernel dump.
- It does not recommend running ring-0 payloads blindly on a console.

## Lab

| Role | Detail |
|---|---|
| Target | PS4 14.04 (build `r231040/release_branches/release_14.040`, Nov 26 2026) |
| Secondary | PS4 11.00 used as a control/lab unit |
| Delivery | PS4 browser → `launch.html` → `jb-g.js` → `afterglow-g.js` |
| Server | Local Python HTTP server; logs streamed to `/tail` and `/ag_log` |
| Constraint | No firmware updates; no blind ring-0 writes; disposable game/homebrew only |

LAN addresses are redacted as `<lab-ip>` and `<pc-ip>` in the notes.

## Layout

```
README.md
docs/
  00-STATUS.md              current state, decisions, blockers
  01-KERNEL-DUMP.md         dump hash, base, verification, offsets
  02-LANE-AUDIT.md          kqueue, cdevsw, dce, dmem0, syscall gates
  03-DMEM0-IOCTL.md         the one live surface and its open candidate
  04-HARNESS.md             fuzzer cases, race-close, dmem/dce probes, results
  05-PUBLIC-REPO-DIFF.md    what idntusemodz has that we did not
  06-NEXT-STEPS.md          prioritized plan and do-not-do list
  07-LOGS.md                key log excerpts
  08-REFERENCES.md          sources, tools, upstream files
  09-KQUEUE-FILTERS.md      generic kqueue filters: sysfilt_ops, PROC/AIO/custom
  10-CVE-REPLAY.md          CVE/Sony triggers replay: negative
artifacts/
  verify_kern1404.py        read-only dump verifier
  probe-dce.html            dmem-ioctl + dce-ctx launcher
  HARNESS-CHANGES.md        p41→p45 code additions (snippets)
```

## Español

- [README.es.md](README.es.md) — resumen y estado.
- [docs/es/00-ESTADO.md](docs/es/00-ESTADO.md) — estado y lanes.
- [docs/es/03-DMEM0-IOCTL.es.md](docs/es/03-DMEM0-IOCTL.es.md) — `dmem0`/GC.
- [docs/es/06-PROXIMOS-PASOS.es.md](docs/es/06-PROXIMOS-PASOS.es.md) — próximos pasos.
- [docs/es/09-FILTROS-KQUEUE.es.md](docs/es/09-FILTROS-KQUEUE.es.md) — filtros kqueue/poll.
- [docs/es/10-CVE-REPLAY.es.md](docs/es/10-CVE-REPLAY.es.md) — CVE/netcontrol.

## Licensing

The main `afterglow-g.js` / `jb-g.js` are AGPL-3.0 derivatives of the public
afterglow project and are not copied here. The documents and the small
artifacts are research notes; treat them as private until you decide otherwise.


## Safety and ethics

- Research on a console you own, with data you can lose.
- The 14.04 console is treated as disposable for browser tests; the 2 TB HDD
  is never touched.
- Kernel writes are only attempted after an offline byte-level audit and a
  verified read-back plan.
- No update is accepted on either console.

## Status date

2026-12-13.
