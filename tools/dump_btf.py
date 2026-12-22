#!/usr/bin/env python3
"""Minimal BTF (.BTF) parser -- stdlib only.

Extracts struct/union layouts (member names, byte offsets, sizes) from the
BTF blob embedded in an arm64 kernel Image.

Usage:
  python btf.py kernel.bin --find uhid_device
  python btf.py kernel.bin --dump uhid_device input_dev cred
  python btf.py kernel.bin --search usage
"""
import sys
import struct

KIND_INT = 1
KIND_PTR = 2
KIND_ARRAY = 3
KIND_STRUCT = 4
KIND_UNION = 5
KIND_ENUM = 6
KIND_FWD = 7
KIND_TYPEDEF = 8
KIND_VOLATILE = 9
KIND_CONST = 10
KIND_RESTRICT = 11
KIND_FUNC = 12
KIND_FUNC_PROTO = 13
KIND_VAR = 14
KIND_DATASEC = 15
KIND_FLOAT = 16
KIND_DECL_TAG = 17
KIND_TYPE_TAG = 18
KIND_ENUM64 = 19

KIND_NAMES = {
    0: "UNKN", 1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION",
    6: "ENUM", 7: "FWD", 8: "TYPEDEF", 9: "VOLATILE", 10: "CONST",
    11: "RESTRICT", 12: "FUNC", 13: "FUNC_PROTO", 14: "VAR", 15: "DATASEC",
    16: "FLOAT", 17: "DECL_TAG", 18: "TYPE_TAG", 19: "ENUM64",
}


def find_btf(k):
    """Locate a plausible .BTF header by magic + sane field bounds."""
    import re
    for m in re.finditer(re.escape(b"\x9f\xeb\x01\x00"), k):
        h = m.start()
        if h + 24 > len(k):
            continue
        ver = k[h + 2]
        hdr_len = struct.unpack("<I", k[h + 4:h + 8])[0]
        type_len = struct.unpack("<I", k[h + 12:h + 16])[0]
        str_len = struct.unpack("<I", k[h + 20:h + 24])[0]
        if ver != 1 or hdr_len != 24:
            continue
        if not (0 < type_len < len(k)) or not (0 < str_len < len(k)):
            continue
        if h + hdr_len + type_len + str_len > len(k) + 16:
            continue
        return h
    return None


class BTF:
    def __init__(self, k):
        h = find_btf(k)
        if h is None:
            raise SystemExit("no .BTF found")
        self.h = h
        self.hdr_len, type_off, type_len, str_off, str_len = struct.unpack(
            "<IIIII", k[h + 4:h + 24])
        base = h + self.hdr_len
        self.strs = k[base + str_off:base + str_off + str_len]
        self.types = [None]
        self._parse(k[base + type_off:base + type_off + type_len])

    def s(self, off):
        e = self.strs.find(b"\0", off)
        return self.strs[off:e].decode("utf-8", "replace")

    def _parse(self, buf):
        pos = 0
        n = len(buf)
        while pos < n:
            name_off, info, size_or_type = struct.unpack("<III", buf[pos:pos + 12])
            pos += 12
            vlen = info & 0xFFFF
            kind = (info >> 24) & 0x1F
            kflag = (info >> 31) & 1
            t = {
                "name_off": name_off, "kind": kind, "vlen": vlen,
                "kflag": kflag, "size": size_or_type, "members": [],
                "id": len(self.types),
            }
            if kind in (KIND_STRUCT, KIND_UNION):
                for _ in range(vlen):
                    mn, mt, mo = struct.unpack("<III", buf[pos:pos + 12])
                    pos += 12
                    if kflag:
                        bit_off = mo & 0xFFFFFF
                        bit_sz = (mo >> 24) & 0xFF
                    else:
                        bit_off = mo
                        bit_sz = 0
                    t["members"].append((mn, mt, bit_off, bit_sz))
            elif kind == KIND_ARRAY:
                at, ait, ne = struct.unpack("<III", buf[pos:pos + 12])
                pos += 12
                t["array"] = (at, ait, ne)
            elif kind == KIND_INT:
                pos += 4
            elif kind == KIND_ENUM:
                pos += 8 * vlen
            elif kind == KIND_ENUM64:
                pos += 12 * vlen
            elif kind == KIND_FUNC_PROTO:
                pos += 8 * vlen
            elif kind == KIND_DATASEC:
                pos += 12 * vlen
            elif kind == KIND_VAR:
                pos += 4
            elif kind == KIND_DECL_TAG:
                pos += 4
            self.types.append(t)

    def name(self, tid, depth=0):
        if tid == 0 or tid >= len(self.types):
            return "void"
        t = self.types[tid]
        if depth > 8:
            return "..."
        k = t["kind"]
        nm = self.s(t["name_off"]) if t["name_off"] else ""
        if k == KIND_PTR:
            return self.name(t["size"], depth + 1) + " *"
        if k in (KIND_TYPEDEF, KIND_CONST, KIND_VOLATILE, KIND_RESTRICT, KIND_TYPE_TAG):
            inner = self.name(t["size"], depth + 1)
            return nm if (k == KIND_TYPEDEF and nm) else inner
        if k == KIND_ARRAY:
            at, _, ne = t["array"]
            return "%s[%d]" % (self.name(at, depth + 1), ne)
        if k in (KIND_STRUCT, KIND_UNION):
            return ("struct " if k == KIND_STRUCT else "union ") + (nm or "?")
        if k == KIND_INT:
            return nm or "int"
        if k == KIND_FUNC_PROTO:
            return "func_proto"
        if k == KIND_FUNC:
            return "func " + (nm or "?")
        if k == KIND_ENUM:
            return "enum " + (nm or "?")
        return nm or KIND_NAMES.get(k, "?")

    def find(self, name, kinds=(KIND_STRUCT, KIND_UNION, KIND_TYPEDEF)):
        out = []
        for t in self.types[1:]:
            if t["kind"] in kinds and self.s(t["name_off"]) == name:
                out.append(t)
        return out

    def dump(self, name, maxdepth=1, _depth=0, _seen=None):
        if _seen is None:
            _seen = set()
        hits = [t for t in self.find(name) if t["kind"] in (KIND_STRUCT, KIND_UNION)]
        if not hits:
            hits2 = self.find(name, (KIND_TYPEDEF,))
            if hits2:
                return "# %s is a typedef of %s\n" % (name, self.name(hits2[0]["size"]))
            return "# %s not found (struct/union)\n" % name
        t = hits[0]
        indent = "  " * _depth
        lines = ["%s%s %s {  /* size %d (0x%x), id %d */" % (
            indent, KIND_NAMES[t["kind"]].lower(), name, t["size"], t["size"], t["id"])]
        for mn, mt, bit_off, bit_sz in t["members"]:
            fname = self.s(mn) if mn else "<anon>"
            extra = " : %d" % bit_sz if bit_sz else ""
            lines.append("%s  +0x%03x (%-6d) %-32s %s%s" % (
                indent, bit_off // 8, bit_off // 8, fname, self.name(mt), extra))
        lines.append("%s}" % indent)
        return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    k = open(sys.argv[1], "rb").read()
    b = BTF(k)
    print("BTF @ %d, %d types" % (b.h, len(b.types) - 1))
    mode = sys.argv[2]
    if mode == "--dump":
        for nm in sys.argv[3:]:
            print(b.dump(nm))
    elif mode == "--find":
        pat = sys.argv[3]
        for t in b.types[1:]:
            if t["kind"] in (KIND_STRUCT, KIND_UNION, KIND_TYPEDEF) and pat in b.s(t["name_off"]):
                print("%-8s %-40s size=%d" % (KIND_NAMES[t["kind"]], b.s(t["name_off"]), t["size"]))
    elif mode == "--search":
        pat = sys.argv[3]
        for t in b.types[1:]:
            if t["kind"] in (KIND_STRUCT, KIND_UNION):
                for mn, mt, bo, bs in t["members"]:
                    if pat in b.s(mn):
                        print("%-34s +0x%03x  %s" % (
                            b.s(t["name_off"]), bo // 8, b.name(mt)))
                        break


if __name__ == "__main__":
    main()
