#!/usr/bin/env python3
"""
extract.py - PE resource extractor and static triage for the Photo.scr/XMR dropper.

Usage:
    python3 extract.py <sample.bin> [-o outdir]

What it does:
  1. Parses the PE headers (no external deps).
  2. Rebuilds the RVA -> file-offset map from the section table.
  3. Walks the resource tree and dumps every leaf.
  4. Reports entropy per section so packed blobs stand out.
  5. Fingerprints any dumped leaf that starts with MZ.

Everything is read-only. Nothing is executed.
"""

import argparse
import collections
import hashlib
import math
import os
import struct
import sys


# ----------------------------------------------------------------------------
# PE parsing
# ----------------------------------------------------------------------------

class PE:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not an MZ file")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise ValueError("bad PE signature")

        (self.machine, self.nsections, self.timestamp, _symptr,
         _nsym, self.optsize, self.characteristics) = struct.unpack_from(
            "<HHIIIHH", data, e_lfanew + 4)

        self.opt = e_lfanew + 24
        self.magic = struct.unpack_from("<H", data, self.opt)[0]
        self.imagebase = struct.unpack_from("<I", data, self.opt + 28)[0]
        self.entrypoint = struct.unpack_from("<I", data, self.opt + 16)[0]
        self.sizeofimage = struct.unpack_from("<I", data, self.opt + 56)[0]
        self.subsystem = struct.unpack_from("<H", data, self.opt + 68)[0]

        self.datadir_count = struct.unpack_from("<I", data, self.opt + 92)[0]
        self.datadirs = []
        dd = self.opt + 96
        for i in range(min(self.datadir_count, 16)):
            self.datadirs.append(struct.unpack_from("<II", data, dd + i * 8))

        self.sections = []
        sec = self.opt + self.optsize
        for i in range(self.nsections):
            o = sec + i * 40
            name = data[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
            chars = struct.unpack_from("<I", data, o + 36)[0]
            self.sections.append({
                "name": name, "vaddr": vaddr, "vsize": vsize,
                "rawptr": rawptr, "rawsize": rawsize, "chars": chars,
            })

    def rva2off(self, rva):
        for s in self.sections:
            span = max(s["vsize"], s["rawsize"])
            if s["vaddr"] <= rva < s["vaddr"] + span:
                delta = rva - s["vaddr"]
                if delta >= s["rawsize"]:
                    return None
                return s["rawptr"] + delta
        return None

    def dir_rva(self, idx):
        if idx < len(self.datadirs):
            return self.datadirs[idx]
        return (0, 0)

    def cstr(self, rva):
        off = self.rva2off(rva)
        if off is None:
            return None
        end = self.data.find(b"\0", off)
        if end < 0:
            return None
        return self.data[off:end].decode("latin-1", "replace")


def entropy(buf):
    if not buf:
        return 0.0
    counts = collections.Counter(buf)
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# ----------------------------------------------------------------------------
# Import table
# ----------------------------------------------------------------------------

def parse_imports(pe):
    """Yield (dll, [func, ...]) tuples."""
    rva, _size = pe.dir_rva(1)
    if not rva:
        return
    off = pe.rva2off(rva)
    if off is None:
        return
    idx = 0
    while True:
        o = off + idx * 20
        if o + 20 > len(pe.data):
            return
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", pe.data, o)
        if name_rva == 0:
            return
        dll = pe.cstr(name_rva)
        if dll is None:
            return
        funcs = []
        thunk_rva = oft or ft
        toff = pe.rva2off(thunk_rva)
        if toff is not None:
            j = 0
            while True:
                entry = struct.unpack_from("<I", pe.data, toff + j * 4)[0]
                if entry == 0:
                    break
                if entry & 0x80000000:
                    funcs.append("#%d" % (entry & 0xFFFF))
                else:
                    funcs.append(pe.cstr(entry + 2) or "?")
                j += 1
                if j > 4096:
                    break
        yield dll, funcs
        idx += 1
        if idx > 256:
            return


def imphash(imports):
    parts = []
    for dll, funcs in imports:
        stem = dll.lower().rsplit(".", 1)[0]
        for f in funcs:
            parts.append(stem + "." + f.lower())
    return hashlib.md5(",".join(parts).encode()).hexdigest()


# ----------------------------------------------------------------------------
# Resource tree
# ----------------------------------------------------------------------------

RT_NAMES = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG",
    6: "STRING", 7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA",
    11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION",
    24: "MANIFEST",
}


def walk_resources(pe, outdir):
    rva, size = pe.dir_rva(2)
    if not rva:
        return []
    base = pe.rva2off(rva)
    if base is None:
        return []

    leafs = []

    def read_dir(off, depth, path):
        if depth > 4:
            return
        named, ids = struct.unpack_from("<HH", pe.data, off + 12)
        for i in range(named + ids):
            eo = off + 16 + i * 8
            name_field, target = struct.unpack_from("<II", pe.data, eo)
            if name_field & 0x80000000:
                so = base + (name_field & 0x7FFFFFFF)
                ln = struct.unpack_from("<H", pe.data, so)[0]
                label = pe.data[so + 2:so + 2 + ln * 2].decode("utf-16le", "replace")
            else:
                label = str(name_field)
                if depth == 0:
                    label = "%s(%s)" % (RT_NAMES.get(name_field, "TYPE"), label)

            if target & 0x80000000:
                read_dir(base + (target & 0x7FFFFFFF), depth + 1, path + "/" + label)
            else:
                de = base + target
                data_rva, data_size, cp, _res = struct.unpack_from("<IIII", pe.data, de)
                doff = pe.rva2off(data_rva)
                if doff is None:
                    continue
                blob = pe.data[doff:doff + data_size]
                leafs.append({
                    "path": path + "/" + label,
                    "rva": data_rva,
                    "size": data_size,
                    "codepage": cp,
                    "entropy": round(entropy(blob), 4),
                    "is_pe": blob[:2] == b"MZ",
                    "blob": blob,
                })

    read_dir(base, 0, "")
    return leafs


# ----------------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------------

def fmt_ts(ts):
    import datetime
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return "?"


SUBSYS = {1: "NATIVE", 2: "GUI", 3: "CUI", 9: "WINCE_GUI", 10: "EFI_APP"}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sample")
    ap.add_argument("-o", "--outdir", default="samples")
    args = ap.parse_args()

    data = open(args.sample, "rb").read()
    pe = PE(data)
    os.makedirs(args.outdir, exist_ok=True)

    print("=" * 74)
    print("FILE      : %s" % args.sample)
    print("SIZE      : %d bytes" % len(data))
    print("MD5       : %s" % hashlib.md5(data).hexdigest())
    print("SHA1      : %s" % hashlib.sha1(data).hexdigest())
    print("SHA256    : %s" % hashlib.sha256(data).hexdigest())
    print("-" * 74)
    print("MACHINE   : 0x%04X" % pe.machine)
    print("SUBSYSTEM : %s (%d)" % (SUBSYS.get(pe.subsystem, "?"), pe.subsystem))
    print("TIMESTAMP : %s  (raw %d)" % (fmt_ts(pe.timestamp), pe.timestamp))
    print("ENTRYPOINT: RVA 0x%X  (VA 0x%X)" % (pe.entrypoint,
                                               pe.imagebase + pe.entrypoint))
    print("IMAGEBASE : 0x%X" % pe.imagebase)
    print("OVERLAY   : %d bytes" % max(
        0, len(data) - max((s["rawptr"] + s["rawsize"]) for s in pe.sections)))
    print("-" * 74)

    print("SECTIONS")
    print("  %-10s %-10s %-10s %-10s %-8s" % ("name", "vaddr", "vsize", "rawsize", "entropy"))
    for s in pe.sections:
        raw = data[s["rawptr"]:s["rawptr"] + s["rawsize"]]
        print("  %-10s 0x%-8X 0x%-8X 0x%-8X %-8.3f%s" % (
            s["name"], s["vaddr"], s["vsize"], s["rawsize"],
            entropy(raw), "   <-- high" if entropy(raw) > 7.2 else ""))

    imports = list(parse_imports(pe))
    print("-" * 74)
    print("IMPORTS (%d DLLs, %d functions, imphash %s)" % (
        len(imports), sum(len(f) for _, f in imports), imphash(imports)))
    for dll, funcs in imports:
        print("  %s" % dll)
        for f in funcs:
            print("      %s" % f)

    leafs = walk_resources(pe, args.outdir)
    print("-" * 74)
    print("RESOURCES (%d leaves)" % len(leafs))
    for r in leafs:
        print("  %-28s rva=0x%-8X size=%-9d ent=%-7.3f%s" % (
            r["path"], r["rva"], r["size"], r["entropy"],
            "  [PE!]" if r["is_pe"] else ""))

    print("-" * 74)
    print("DUMPED")
    for r in leafs:
        safe = r["path"].strip("/").replace("/", "_").replace("(", "_").replace(")", "")
        ext = ".bin"
        if r["blob"][:4] == b"\x28\x00\x00\x00":
            ext = ".ico"
        elif r["is_pe"]:
            ext = ".exe"
        elif r["path"].endswith("MANIFEST"):
            ext = ".xml"
        fn = os.path.join(args.outdir, "%s%s" % (safe, ext))
        with open(fn, "wb") as fh:
            fh.write(r["blob"])
        extra = ""
        if r["is_pe"]:
            try:
                sub = PE(r["blob"])
                secnames = " ".join(s["name"] for s in sub.sections)
                extra = ("  sub-PE ep=0x%X ts=%s sections=[%s]" % (
                    sub.entrypoint, fmt_ts(sub.timestamp), secnames))
            except Exception as exc:
                extra = "  sub-PE parse failed: %s" % exc
        print("  %s  (%d bytes, sha256 %s)%s" % (
            fn, len(r["blob"]), hashlib.sha256(r["blob"]).hexdigest()[:16], extra))

    print("=" * 74)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print("error: %s" % exc, file=sys.stderr)
        sys.exit(1)
