# 08 — References

## Public 14.04 repository (reference)

- <https://github.com/idntusemodz/14.04-Webkit-Testing>
- Public probe: <https://idntusemodz.github.io/14.04-Webkit-Testing/probe/>
- Latest commits at time of writing:
  - `33240ef` — dmem direct-map windows decoded
  - `4e257fc` — p35 dmem ioctl dispatch reachable
  - `b5921fe` — device d_ioctl audit, dmem0 live surface

Key public documents:

- `README_1404_STATUS.md`
- `research/MAP_1404_exploit_primitives.md`
- `research/FINDING_1404_device_ioctl_lane_live.md`
- `research/FINDING_1404_device_ioctl_audit.md`
- `research/FINDING_1404_kqueue_core_closed.md`
- `research/FINDING_1404_dce_flip.md`
- `research/PROBE_p14_dce_ioctl.md`
- `research/PROBE_p15_dce_ctx.md`
- `research/PROBE_p16_flip_census.md`
- `research/PROBE_p17_panic_fuzzer.md`
- `research/FINDING_1404_no_public_port_exists.md`
- `research/SCOPING_1404_nondevice_bug.md`

## Kernel artifact

- Live 14.04 kernel dump (flat capture), 44,040,192 bytes
- SHA-256: `02a24fef18c4993e0c5f1c5a22ea83114dab2d7fb32e7a0d63fce488d90f3563`
- Original source: yxbxO/ps4-14.04-kernel-dump (`kernel-14.04.bin.gz`)
- Our verifier: `verify_kern1404.py`

Do not commit the binary. The hash and verifier output are the evidence.

## Upstream exploit and tools

- Afterglow kernel exploit (14.02 base) and `afterglow-g.js` / `jb-g.js`
- `ps4_offsets.js` (14.04 table, dump-verified comments)
- `int64.js`, `core.js`, `mem.js`
- `yxbxO/ps4-hen` (1404.c / 1404.h, `hen1404.bin` build source)
- PSPDF/FreeBSD 9 syscall numbering reference

## Local files referenced in this repo

```
probe/launch.html
probe/jb-g.js
probe/afterglow-g.js
probe/race.html
probe/probe-dce.html
probe/stubs0.html
probe/mutate2.html
verify_kern1404.py
ps4_offsets.js
```

## Numbers to keep

| Item | Value |
|---|---|
| 14.04 kernel base | `0xffffffffca688000` |
| Text RVA | `0xcfe988` |
| `swap_rbp` RVA | `0x0a81418` |
| `knote_fdclose` RVA | `0xe6fe0` |
| `apm d_close` stub | `caa131c0` |
| `apm_free_clone` orphan | `ca7cd1f0` |
| `dce d_ioctl` | `0xffffffffcab956a0` |
| `dmem d_ioctl` | `0xffffffffca90c320` |
| `dmem 0x80188008` vtable | `[[0x1a21b70]+0x30]` |
| Direct-map translator | `0x278f80` |
| Census | 302 hits / 298 unique / 117 Sony |
| `spinOff` | 63674 (`0xF8BA`) |
| `hen1404.bin` SHA-256 | `345f559871cde914b8d95c99f823708e9d86f792dcb8141424b14a09911e4d46` |
