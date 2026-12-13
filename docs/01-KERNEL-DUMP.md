# 01 — 14.04 kernel dump and verification

## Artifact

| Field | Value |
|---|---|
| File | `kernel1404.bin` (flat live kernel capture) |
| Compressed source | `kernel-14.04.bin.gz` |
| Decompressed size | 44,040,192 bytes |
| SHA-256 | `02a24fef18c4993e0c5f1c5a22ea83114dab2d7fb32e7a0d63fce488d90f3563` |
| Capture VA / base | `0xffffffffca688000` |
| Text RVA | `0xcfe988` |
| Build string | `r231040/release_branches/release_14.040 Nov 26 2026` |

The dump is a memory capture, not the AES `80010002` segment. All offline
offsets below are file offsets into this image (the kernel's own call targets
are file offsets in the image).

## Verification

`verify_kern1404.py` (read-only; decompresses in memory) checks every table
entry against the dump.

Result:

```
PATCHES[15]: 15/15 PASS
HEN hook sites: 2/2 PASS
RESULT: ALL CHECKS PASS
```

Two HEN hook sites:

| RVA | Bytes |
|---|---|
| `0x6a3e39` | `e8 72 38 f8 ff` |
| `0x6a406a` | `e8 41 36 f8 ff` |

Kernel data offsets are consistent with the table:

- `prison0` = `0x…cc0e4110` (data VA above capture base)
- `rootvnode` / `allproc` = `0xffffcf6c…` (direct-map heap pointers)
- `sysent` stores `0` at the table RVA with the real pointer at `+8`
  (the table uses stride `0x30`, not the `0x50` assumed by some WIP ports)
- 11 `k1404_*` function RVAs land on `55 48 89 e5` (`push rbp; mov rbp,rsp`)

## Offsets resolved during this work

| Item | RVA / value | Note |
|---|---|---|
| `swap_rbp` gadget | `0x0a81418` (`4e 95 c3`) | unique; `0x0a81478` is wrong |
| `knote_fdclose` | `0xe6fe0` | byte-identical to 14.02 |
| `apm d_close` stub | `caa131c0` | `xor eax,eax; ret` |
| `apm_free_clone` (orphan) | `ca7cd1f0` | no callers / no pointer refs |
| generic no-op stub | `caa131c0` | 14.04 equivalent of `96b9b250` |
| generic ENODEV stub | `caa14fd0` | 14.04 equivalent of `96b9d060` |
| `dce d_ioctl` | `0xffffffffcab956a0` | real dispatcher |
| `dmem d_ioctl` | `0xffffffffca90c320` | live, gated |
| `dmem d_open` | `0xffffffffca90c280` | denylist of two cred types |

## What the dump proves

- The 14.04 patch table and HEN hook sites are correct for this build.
- The kernel is 14.02 minus `apm_clone`: exactly one cdevsw handler changed
  from a real function to a stub (`apm d_close`).
- Therefore a 14.04 escalation must be a bug that also exists in 14.02, not a
  new bug Sony introduced.

## What it does not prove

- The userland `SceShellCore` / `SceShellUI` HEN-payload patches (not in a
  kernel dump).
- That any candidate is reachable from the browser sandbox (that is the
  hardware probe's job).

## Re-run

```powershell
python -I verify_kern1404.py <path-to-kernel-14.04.bin.gz>
```

Do not commit the 44 MB dump to a public repository. Keep the hash and the
verification output instead.
