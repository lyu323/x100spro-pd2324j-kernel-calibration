#!/usr/bin/env python3
"""Minimal Android A/B OTA payload.bin dumper (stdlib only).

Supports REPLACE / REPLACE_BZ / REPLACE_XZ / ZERO operations, which covers
the boot / vendor_boot / vendor_dlkm partitions of a stock vivo payload.

Usage:
  python dump_payload.py <payload.bin> --list
  python dump_payload.py <payload.bin> --extract boot --out boot.img
"""
import sys
import os
import lzma
import bz2
import struct

try:
    import zstandard
except ImportError:  # only needed for REPLACE_ZSTD ops
    zstandard = None

OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_MOVE = 2
OP_BSDIFF = 3
OP_SOURCE_COPY = 4
OP_SOURCE_BSDIFF = 5
OP_ZERO = 6
OP_DISCARD = 7
OP_REPLACE_XZ = 8
OP_REPLACE_ZSTD = 14

OP_NAMES = {
    OP_REPLACE: "REPLACE", OP_REPLACE_BZ: "REPLACE_BZ", OP_MOVE: "MOVE",
    OP_BSDIFF: "BSDIFF", OP_SOURCE_COPY: "SOURCE_COPY",
    OP_SOURCE_BSDIFF: "SOURCE_BSDIFF", OP_ZERO: "ZERO", OP_DISCARD: "DISCARD",
    OP_REPLACE_XZ: "REPLACE_XZ", OP_REPLACE_ZSTD: "REPLACE_ZSTD",
}


def read_varint(buf, pos):
    shift = 0
    result = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def walk(buf, start=0, end=None):
    """Yield (field_number, wire_type, value) for a protobuf message blob."""
    pos = start
    if end is None:
        end = len(buf)
    while pos < end:
        key, pos = read_varint(buf, pos)
        fnum = key >> 3
        wtype = key & 7
        if wtype == 0:
            val, pos = read_varint(buf, pos)
            yield fnum, wtype, val
        elif wtype == 2:
            ln, pos = read_varint(buf, pos)
            yield fnum, wtype, buf[pos:pos + ln]
            pos += ln
        elif wtype == 5:
            yield fnum, wtype, buf[pos:pos + 4]
            pos += 4
        elif wtype == 1:
            yield fnum, wtype, buf[pos:pos + 8]
            pos += 8
        else:
            raise ValueError("unsupported wire type %d at %d" % (wtype, pos))


def parse_extent(blob):
    start_block = 0
    num_blocks = 0
    for f, w, v in walk(blob):
        if f == 1 and w == 0:
            start_block = v
        elif f == 2 and w == 0:
            num_blocks = v
    return start_block, num_blocks


def parse_op(blob):
    op = {"type": 0, "data_offset": 0, "data_length": 0, "dst": []}
    for f, w, v in walk(blob):
        if f == 1 and w == 0:
            op["type"] = v
        elif f == 2 and w == 0:
            op["data_offset"] = v
        elif f == 3 and w == 0:
            op["data_length"] = v
        elif f == 6 and w == 2:
            op["dst"].append(parse_extent(v))
    return op


def parse_partition(blob):
    part = {"name": None, "ops": [], "size": 0, "hash": None}
    for f, w, v in walk(blob):
        if f == 1 and w == 2:
            part["name"] = v.decode("utf-8", "replace")
        elif f == 7 and w == 2:
            # new_partition_info: PartitionInfo { size = 1; hash = 2 }
            for f2, w2, v2 in walk(v):
                if f2 == 1 and w2 == 0:
                    part["size"] = v2
                elif f2 == 2 and w2 == 2:
                    part["hash"] = v2.hex()
        elif f == 8 and w == 2:
            part["ops"].append(parse_op(v))
    return part


def load_manifest(path):
    with open(path, "rb") as fh:
        head = fh.read(24)
        if head[:4] != b"CrAU":
            raise SystemExit("not a CrAU payload: %r" % head[:4])
        version = struct.unpack(">Q", head[4:12])[0]
        manifest_size = struct.unpack(">Q", head[12:20])[0]
        sig_size = struct.unpack(">I", head[20:24])[0] if version >= 2 else 0
        manifest = fh.read(manifest_size)
        fh.read(sig_size)
        data_start = 24 + manifest_size + sig_size
    return version, manifest, data_start


def parse_manifest(manifest):
    parts = []
    block_size = 4096
    for f, w, v in walk(manifest):
        if f == 3 and w == 0:
            block_size = v
        elif f == 13 and w == 2:
            parts.append(parse_partition(v))
    return block_size, parts


def extract(payload, data_start, block_size, part, out_path):
    total = sum(n for op in part["ops"] for _, n in op["dst"]) * block_size
    print("  partition %s: %d ops, declared size %d, extent-mapped %d"
          % (part["name"], len(part["ops"]), part["size"], total))
    with open(payload, "rb") as fh, open(out_path, "wb") as out:
        for idx, op in enumerate(part["ops"]):
            t = op["type"]
            if t in (OP_ZERO, OP_DISCARD):
                n = sum(x[1] for x in op["dst"]) * block_size
                out.write(b"\0" * n)
                continue
            if t in (OP_MOVE, OP_BSDIFF, OP_SOURCE_COPY, OP_SOURCE_BSDIFF):
                raise SystemExit("op %d is incremental (%s); this is a full payload, unexpected"
                                 % (idx, OP_NAMES.get(t, t)))
            fh.seek(data_start + op["data_offset"])
            raw = fh.read(op["data_length"])
            if t == OP_REPLACE:
                data = raw
            elif t == OP_REPLACE_BZ:
                data = bz2.decompress(raw)
            elif t == OP_REPLACE_XZ:
                data = lzma.decompress(raw, format=lzma.FORMAT_XZ)
            elif t == OP_REPLACE_ZSTD:
                data = zstandard.ZstdDecompressor().decompress(
                    raw, max_output_size=256 * 1024 * 1024)
            else:
                raise SystemExit("unsupported op type %d" % t)
            want = sum(n for _, n in op["dst"]) * block_size
            if len(data) < want:
                data = data + b"\0" * (want - len(data))
            out.write(data)
            print("    op %2d %-12s %9d -> %9d" % (idx, OP_NAMES[t], len(raw), len(data)))
    sz = os.path.getsize(out_path)
    print("  wrote %s (%d bytes)" % (out_path, sz))
    return sz


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    payload = sys.argv[1]
    version, manifest, data_start = load_manifest(payload)
    block_size, parts = parse_manifest(manifest)
    print("payload v%d, manifest %d bytes, data starts at %d, block_size %d"
          % (version, len(manifest), data_start, block_size))
    print("%-28s %14s  %s" % ("partition", "size", "ops"))
    for p in parts:
        print("%-28s %14d  %d" % (p["name"], p["size"], len(p["ops"])))
    if "--list" in sys.argv:
        return
    if "--extract" in sys.argv:
        name = sys.argv[sys.argv.index("--extract") + 1]
        out_path = None
        if "--out" in sys.argv:
            out_path = sys.argv[sys.argv.index("--out") + 1]
        else:
            out_path = name + ".img"
        target = [p for p in parts if p["name"] == name]
        if not target:
            raise SystemExit("partition %r not found" % name)
        extract(payload, data_start, block_size, target[0], out_path)


if __name__ == "__main__":
    main()
