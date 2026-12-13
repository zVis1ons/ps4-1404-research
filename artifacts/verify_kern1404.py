#!/usr/bin/env python3
"""
verify_kern1404.py -- offline verification of a PS4 14.04 kernel image against
the offset tables in this project. Read-only: it never writes anything.

Accepted inputs:
  * a gzipped raw kernel image (the original format), or
  * a raw kernel image, or
  * an ELF kernel (ET_EXEC/ET_DYN, x86-64), or
  * any large blob (with --scan) to locate candidate ELF headers and the
    `release_14.040` build string inside a decrypted PUP container.

Usage:
    python -I verify_kern1404.py "C:/path/to/kernel-14.04.bin.gz"
    python -I verify_kern1404.py --elf "C:/path/to/kernel-14.04.elf"
    python -I verify_kern1404.py --scan "C:/path/to/PS4UPDATE1.PUP.dec"

Checks (same tables as before):
  1. Size / SHA-256 of the raw image when it is the exact known dump.
  2. Every PATCHES[] {RVA, expected original bytes} entry (15 sites).
  3. HEN hook sites 0x6a3e39 / 0x6a406a.
  4. prison0 / rootvnode / allproc / sysent u64 values.
  5. Reports which RVA->file-offset mapping matched, so a captured-base or
     ELF-link-base mismatch is visible instead of silent.

Notes:
  The table RVAs are relative to the 14.04 image base 0xffffffffca688000.
  For an ELF the tool tries three mappings and keeps the one that matches the
  most PATCHES sites: raw file offset, elf_link_base + RVA, captured_base + RVA.
"""
import gzip, hashlib, mmap, struct, sys

EXPECT_SHA = "02a24fef18c4993e0c5f1c5a22ea83114dab2d7fb32e7a0d63fce488d90f3563"
EXPECT_SIZE = 44040192
CAPTURED_BASE = 0xffffffffca688000
ELF_MAGIC = b"\x7fELF"

# PATCHES: (RVA, expected original bytes hex, label)  -- from afterglow-g.js
PATCHES = [
    (0x0000acd, "76",   "bcopy"),
    (0x02bda0d, "76",   "bzero"),
    (0x02bda51, "76",   "pagezero"),
    (0x02bdacd, "76",   "memcpy"),
    (0x02bdb11, "76",   "pagecopy"),
    (0x02bdb93, "76",   "word-zero (new in 14.04)"),
    (0x02be16d, "76",   "copyinstr"),
    (0x02be23d, "76",   "copystr"),
    (0x02be3ad, "76",   "copyout (new in 14.04)"),
    (0x01b7c62, "0f85", "dlsym first check"),
    (0x01b7c70, "0f85", "dlsym second check"),
    (0x01b7694, "0f84", "load_prx"),
    (0x01b7caf, "0f85", "dlsym open to all callers"),
    (0x0628ac4, "7407", "self verification"),
    (0x06293af, "7541", "delayed panic on suspend"),
]

# HEN hook sites -- from afterglow-g.js HEN_HOOK_SITES["14.04"]
HOOKS = [
    (0x6a3e39, "e87238f8ff", "mountpfs_hook1"),
    (0x6a406a, "e84136f8ff", "mountpfs_hook2"),
]

# kernel data RVAs (u64 little-endian) -- from ps4_offsets.js 14.04
PTRS = [
    (0x0111fa18, "prison0"),
    (0x02136e90, "rootvnode"),
    (0x01b28538, "allproc"),
    (0x01102b70, "sysent (+8 ptr)"),
]

FUNCS = [
    (0x00009520, "malloc"), (0x000096e0, "free"),
    (0x002bdac0, "memcpy"), (0x001fa870, "memset"),
    (0x00395060, "memcmp"), (0x0036b880, "strlen"),
    (0x002e0a90, "printf"), (0x000a3840, "sx_xlock"),
    (0x000a3a00, "sx_xunlock"), (0x001e0590, "fpu_kern_enter"),
    (0x001e0650, "fpu_kern_leave"),
]


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]


def load(path):
    """Return (image_bytes, kind)."""
    with open(path, "rb") as f:
        head = f.read(4)
    if head[:2] == b"\x1f\x8b":
        with gzip.open(path, "rb") as f:
            return f.read(), "gzip"
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] == ELF_MAGIC:
        return data, "elf"
    return data, "raw"


def parse_elf(img):
    """Return dict with entry, type, machine, min_vaddr and PT_LOAD segments."""
    if len(img) < 64 or img[:4] != ELF_MAGIC:
        return None
    if img[4] != 2:                      # ELFCLASS64
        return None
    e_type = u16(img, 0x10)
    e_machine = u16(img, 0x12)
    e_entry = u64(img, 0x18)
    e_phoff = u64(img, 0x20)
    e_phentsize = u16(img, 0x36)
    e_phnum = u16(img, 0x38)
    segs = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        if o + 56 > len(img):
            break
        p_type = u32(img, o)
        if p_type != 1:                  # PT_LOAD
            continue
        segs.append({
            "flags": u32(img, o + 4),
            "off": u64(img, o + 8),
            "vaddr": u64(img, o + 16),
            "filesz": u64(img, o + 32),
            "memsz": u64(img, o + 40),
        })
    if not segs:
        return None
    base = min(s["vaddr"] for s in segs)
    return {
        "type": e_type, "machine": e_machine, "entry": e_entry,
        "base": base, "segs": segs,
    }


class Reader:
    """RVA reader with candidate mapping detection."""

    def __init__(self, img, elf, kind, shift=0):
        self.img = img
        self.elf = elf
        self.kind = kind
        self.shift = shift
        self.mode = None
        self.modes = ["raw"]
        if elf:
            self.modes += ["elf", "cap"]

    def _try(self, mode, rva, n):
        rva = rva + self.shift
        if mode == "raw":
            off = rva
            if off + n <= len(self.img):
                return self.img[off:off + n]
            return None
        if not self.elf:
            return None
        va = (self.elf["base"] if mode == "elf" else CAPTURED_BASE) + rva
        for s in self.elf["segs"]:
            if s["vaddr"] <= va and va + n <= s["vaddr"] + s["filesz"]:
                off = s["off"] + (va - s["vaddr"])
                if off + n <= len(self.img):
                    return self.img[off:off + n]
        return None

    def read(self, rva, n):
        if self.mode is not None:
            got = self._try(self.mode, rva, n)
            if got is not None:
                return got, self.mode
        for m in self.modes:
            got = self._try(m, rva, n)
            if got is not None:
                self.mode = m
                return got, m
        return None, None

    def probe_modes(self):
        """Score each mapping by how many PATCHES sites it satisfies."""
        score = {m: 0 for m in self.modes}
        for rva, exp_hex, _ in PATCHES:
            exp = bytes.fromhex(exp_hex)
            for m in self.modes:
                got = self._try(m, rva, len(exp))
                if got == exp:
                    score[m] += 1
        best = max(score, key=score.get)
        if score[best] > 0:
            self.mode = best
        return score


def scan_blob(path):
    """Find ELF headers and the build string in a possibly huge blob."""
    print(f"scan      = {path}")
    try:
        with open(path, "rb") as f:
            size = f.seek(0, 2)
            f.seek(0)
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                print(f"size      = {size} bytes")
                # build string
                for needle in (b"release_14.040", b"release_14.04",
                               b"14.040", b"FreeBSD"):
                    pos = mm.find(needle)
                    hits = []
                    while pos != -1 and len(hits) < 8:
                        hits.append(pos)
                        pos = mm.find(needle, pos + 1)
                    print(f"  {needle.decode():16s} "
                          + (", ".join(f"0x{p:x}" for p in hits) if hits
                             else "<not found>"))
                # ELF candidates (require 64-bit LSB x86-64, phnum sane)
                print("  -- ELF candidates --")
                found = 0
                pos = mm.find(ELF_MAGIC)
                while pos != -1 and found < 32:
                    if pos + 64 <= size and mm[pos + 4] == 2 and mm[pos + 5] == 1:
                        e_type = u16(mm, pos + 0x10)
                        e_mach = u16(mm, pos + 0x12)
                        e_phnum = u16(mm, pos + 0x38)
                        if e_mach == 62 and e_type in (2, 3) and 0 < e_phnum <= 16:
                            e_entry = u64(mm, pos + 0x18)
                            print(f"    0x{pos:08x} type={e_type} "
                                  f"entry=0x{e_entry:016x} phnum={e_phnum}")
                            found += 1
                    pos = mm.find(ELF_MAGIC, pos + 1)
                if found == 0:
                    print("    <none>")
    except Exception as exc:                     # noqa: BLE001
        print(f"  scan failed: {exc}")


def main(path, force_scan=False, shift=0):
    ok = True

    def line(s=""):
        print(s)

    if force_scan:
        scan_blob(path)
        return 0

    img, kind = load(path)
    n = len(img)
    h = hashlib.sha256(img).hexdigest()
    elf = parse_elf(img) if kind == "elf" else None
    rd = Reader(img, elf, kind, shift)

    line(f"input     = {path}")
    line(f"kind      = {kind}")
    if shift:
        line(f"shift     = {shift:+#x}")
    line(f"size      = {n} bytes"
         + (f" (raw expect {EXPECT_SIZE})" if kind != "elf" else ""))
    line(f"sha256    = {h}")
    if kind == "gzip":
        if n == EXPECT_SIZE and h == EXPECT_SHA:
            line("            MATCHES the known 14.04 dump (02a24fef...)")
        else:
            line("            differs from the known 14.04 dump")
            ok = False
    line()

    if elf:
        line("== ELF header ==")
        line(f"  type={elf['type']} machine={elf['machine']} "
             f"entry=0x{elf['entry']:016x} base=0x{elf['base']:016x}")
        for s in elf["segs"]:
            line(f"  LOAD off=0x{s['off']:08x} va=0x{s['vaddr']:016x} "
                 f"filesz=0x{s['filesz']:x} memsz=0x{s['memsz']:x} "
                 f"flags={s['flags']}")
        score = rd.probe_modes()
        line("  mapping scores: " + ", ".join(f"{k}={v}" for k, v in score.items()))
        if rd.mode:
            line(f"  using mapping: {rd.mode}")
        else:
            line("  no mapping matched any PATCHES site -- base may be unknown")
        line()

    line("== PATCHES orig-byte guard ==")
    miss = 0
    for rva, exp_hex, label in PATCHES:
        exp = bytes.fromhex(exp_hex)
        got, mode = rd.read(rva, len(exp))
        good = got == exp
        if not good:
            miss += 1
            ok = False
        line(f"  {'PASS' if good else 'FAIL'}  rva=0x{rva:07x} {label:32s} "
             f"exp={exp_hex} got={got.hex() if got else '<oob>'}"
             + (f" [{mode}]" if mode else ""))
    line(f"  -> {len(PATCHES)-miss}/{len(PATCHES)} patch sites verified")
    line()

    line("== HEN hook sites ==")
    for rva, exp_hex, label in HOOKS:
        exp = bytes.fromhex(exp_hex)
        got, mode = rd.read(rva, len(exp))
        good = got == exp
        if not good:
            ok = False
        line(f"  {'PASS' if good else 'FAIL'}  rva=0x{rva:07x} {label:20s} "
             f"exp={exp_hex} got={got.hex() if got else '<oob>'}"
             + (f" [{mode}]" if mode else ""))
    line("  -- pattern scan of the image (detect base mismatch) --")
    hook_deltas = []
    for rva, exp_hex, label in HOOKS:
        pat = bytes.fromhex(exp_hex)
        pos = img.find(pat)
        line(f"     {label} first at file offset: "
             + (f"0x{pos:x}" if pos >= 0 else "<not found>"))
        if pos >= 0:
            hook_deltas.append(pos - rva)
    if hook_deltas and len(set(hook_deltas)) == 1 and hook_deltas[0] != 0:
        sh = hook_deltas[0]
        line(f"  consistent hook shift: {sh:+#x} -- re-scoring PATCHES at rva{sh:+#x}")
        cnt = 0
        for rva, exp_hex, label in PATCHES:
            off = rva + sh
            exp = bytes.fromhex(exp_hex)
            got = img[off:off + len(exp)] if 0 <= off and off + len(exp) <= n else b""
            if got == exp:
                cnt += 1
        line(f"  shifted PATCHES: {cnt}/{len(PATCHES)} match")
        if cnt:
            line("  hint: pass --shift " + f"{sh:+#x}" + " to verify a skewed image")
    line()

    line("== kernel data offsets (u64 at RVA) ==")
    for rva, label in PTRS:
        got, mode = rd.read(rva, 8)
        val = struct.unpack("<Q", got)[0] if got else 0
        line(f"  0x{rva:07x} {label:16s} = 0x{val:016x}"
             + (f" [{mode}]" if mode else " <unmapped>"))
    line()

    line("== sysent: scan +0x00..0x80 for first plausible text pointer ==")
    sb = 0x01102b70
    for i in range(0, 0x80, 8):
        got, _ = rd.read(sb + i, 8)
        if not got:
            continue
        v = struct.unpack("<Q", got)[0]
        if v > 0xffffffff80000000:
            line(f"  sysent+0x{i:02x} = 0x{v:016x}  <-- likely syscall ptr")
            break
    line()

    line("== HEN kpayload function prologues (first 8 bytes) ==")
    for rva, label in FUNCS:
        got, _ = rd.read(rva, 8)
        line(f"  0x{rva:07x} {label:14s} {got.hex() if got else '<oob>'}")
    line()

    line("== build string scan ==")
    for needle in (b"release_14.040", b"FreeBSD"):
        pos = img.find(needle)
        line(f"  {needle.decode():16s} "
             + (f"file offset 0x{pos:x}" if pos >= 0 else "<not found>"))
    line()

    print("RESULT:", "ALL CHECKS PASS" if ok
          else "ONE OR MORE CHECKS FAILED -- see FAIL / MISMATCH above")
    return 0 if ok else 1


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("usage: python -I verify_kern1404.py <kernel.bin.gz|kernel.elf|image> [--shift N]")
        print("       python -I verify_kern1404.py --scan <large-blob>")
        sys.exit(2)
    if args[0] == "--scan":
        if len(args) != 2:
            print("usage: python -I verify_kern1404.py --scan <large-blob>")
            sys.exit(2)
        sys.exit(main(args[1], force_scan=True))
    force_elf = False
    shift = 0
    path = None
    i = 0
    while i < len(args):
        if args[i] == "--elf":
            force_elf = True
        elif args[i] == "--shift":
            i += 1
            if i >= len(args):
                print("--shift needs a value")
                sys.exit(2)
            shift = int(args[i], 0)
        else:
            path = args[i]
        i += 1
    if not path:
        print("missing kernel path")
        sys.exit(2)
    _ = force_elf
    sys.exit(main(path, shift=shift))
