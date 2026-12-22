#!/usr/bin/env python3
"""Build a per-boot kernelsu.ko for vivo X100s 17.3.5.8 (CVE-2026-99491 chain).

Usage:
    python make_ko.py <base_kernelsu.ko> <symbols-17.3.5.8.txt> <slide_hex> <out.ko>

What it does:
  1. Binds every undefined symbol (SHN_UNDEF) of the module to
     (kernel_symbol_address + KASLR slide) and marks it SHN_ABS.
  2. Rewrites .modinfo vermagic to the exact string the vivo 6.1.172
     kernel requires (the generic GKI build ships 6.1.166-dirty ...).

The base ko is the android14-6.1 module embedded in the installed KernelSU
3.3.2 manager's libksud.so (see scan_ksud_assets.py).
"""

import struct
import sys


RELEASE = "6.1.172-android14-11-maybe-dirty"
SUFFIX = " SMP preempt mod_unload modversions vivo aarch64"
SHN_ABS = 0xFFF1
U64_MAX = (1 << 64) - 1
SLIDE_ALIGN = 0x200000
MAX_SLIDE = 0x3F00000000


def load_symbols(path):
    syms = {}
    with open(path, "r", encoding="ascii", errors="replace") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            syms.setdefault(parts[2], addr)
    return syms


def elf_sections(data):
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ = struct.unpack_from("<II", data, off)
        addr, offset, size = struct.unpack_from("<QQQ", data, off + 0x10)
        link, info, align, entsize = struct.unpack_from("<IIQQ", data, off + 0x28)
        secs.append(
            dict(hdr=off, name_off=name, typ=typ, offset=offset, size=size,
                 link=link, entsize=entsize)
        )
    shstr = secs[e_shstrndx]
    names = data[shstr["offset"]:shstr["offset"] + shstr["size"]]
    for sec in secs:
        end = names.find(b"\0", sec["name_off"])
        sec["name"] = names[sec["name_off"]:end].decode("ascii", "replace")
    return secs


def main():
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    src, syms_path, slide_s, dst = sys.argv[1:5]
    slide = int(slide_s, 16)
    if slide % SLIDE_ALIGN or slide > MAX_SLIDE:
        raise SystemExit("bad slide: %s" % slide_s)

    data = bytearray(open(src, "rb").read())
    syms = load_symbols(syms_path)
    secs = elf_sections(data)
    symsec = next(s for s in secs if s["typ"] == 2)  # SHT_SYMTAB
    strsec = secs[symsec["link"]]
    strings = bytes(data[strsec["offset"]:strsec["offset"] + strsec["size"]])

    patched = missing = total = 0
    for i in range(symsec["size"] // symsec["entsize"]):
        off = symsec["offset"] + i * symsec["entsize"]
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", data, off)
        if st_shndx != 0:
            continue
        end = strings.find(b"\0", st_name)
        name = strings[st_name:end].decode("ascii", "replace")
        if not name:
            continue
        total += 1
        if name not in syms:
            missing += 1
            print("MISSING", name)
            continue
        value = syms[name] + slide
        if value > U64_MAX:
            raise SystemExit("overflow: " + name)
        struct.pack_into("<Q", data, off + 8, value)
        struct.pack_into("<H", data, off + 6, SHN_ABS)
        patched += 1

    modinfo = next(s for s in secs if s["name"] == ".modinfo")
    moff, msize, mhdr = modinfo["offset"], modinfo["size"], modinfo["hdr"]
    entries = [e for e in bytes(data[moff:moff + msize]).split(b"\0") if e]
    n_verm = 0
    for j, entry in enumerate(entries):
        if entry.startswith(b"vermagic="):
            entries[j] = b"zermagic=" + entry[len(b"vermagic="):]
            n_verm += 1
    if n_verm != 1:
        raise SystemExit("unexpected vermagic entries: %d" % n_verm)
    entries.append(b"vermagic=" + (RELEASE + SUFFIX).encode("ascii"))
    blob = b"".join(e + b"\0" for e in entries)
    new_off = (len(data) + 7) & ~7
    data.extend(b"\0" * (new_off - len(data)))
    data.extend(blob)
    struct.pack_into("<Q", data, mhdr + 0x18, new_off)
    struct.pack_into("<Q", data, mhdr + 0x20, len(blob))

    with open(dst, "wb") as fh:
        fh.write(data)
    print("slide=%s undefined_total=%d patched=%d missing=%d -> %s"
          % (slide_s, total, patched, missing, dst))
    if missing:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
