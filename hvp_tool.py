#!/usr/bin/env python3
# HVP Extractor/Repacker for the HVP format used by ObsCure 2.
# Supports extraction, replacement, and rebuilding of HVP archives.
# No external Python packages are required on Linux/Windows with liblzo2/lzo2.dll.
#
# Usage:
#   python hvp_tool.py extract MIB_EN.hvp
#   python hvp_tool.py repack MIB_EN.hvp_extracted MIB_EN_new.hvp
#
# Optional hash list format:
#   CRC32|||PATH_LENGTH|||full/path/to/file.ext
# Put one or more .txt files in hash_lists/ beside this script.

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import struct
import sys
import zlib
from pathlib import Path

MAGIC = 0x00040000
ENTRY_SIZE = 24
DIR_TYPE = 4
FILE_RAW = 0
FILE_LZO = 1
ALIGN = 0x20

def align_up(x, a=ALIGN):
    return (x + a - 1) & ~(a - 1)

def load_lzo():
    names = []
    found = ctypes.util.find_library("lzo2")
    if found:
        names.append(found)
    if os.name == "nt":
        names += ["lzo2.dll", "lzo2_64.dll"]
    else:
        names += ["liblzo2.so.2", "liblzo2.so"]
    for name in names:
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError:
            lib = None
    if lib is None:
        return None

    # lzo1x_decompress_safe(src, src_len, dst, dst_len*, wrkmem)
    lib.lzo1x_decompress_safe.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p
    ]
    lib.lzo1x_decompress_safe.restype = ctypes.c_int

    # lzo1x_999_compress(src, src_len, dst, dst_len*, wrkmem)
    if hasattr(lib, "lzo1x_999_compress"):
        lib.lzo1x_999_compress.argtypes = [
            ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p
        ]
        lib.lzo1x_999_compress.restype = ctypes.c_int

    if hasattr(lib, "lzo_init"):
        try:
            lib.lzo_init()
        except Exception:
            pass
    return lib

LZO = load_lzo()

def lzo_decompress(src, out_size):
    if LZO is None:
        raise RuntimeError("LZO library not found. Install lzo2.dll on Windows or liblzo2 on Linux.")
    sb = ctypes.create_string_buffer(src)
    dst = ctypes.create_string_buffer(out_size)
    dst_len = ctypes.c_uint(out_size)
    rc = LZO.lzo1x_decompress_safe(sb, len(src), dst, ctypes.byref(dst_len), None)
    if rc != 0:
        raise RuntimeError(f"LZO decompression failed (code {rc})")
    return dst.raw[:dst_len.value]

def lzo_compress(src):
    if LZO is None or not hasattr(LZO, "lzo1x_999_compress"):
        raise RuntimeError("LZO compression library not found. Windows: install lzo2.dll; Linux: install liblzo2.")
    # 999 compression needs a large work buffer. 4 MiB is sufficient for normal HVP assets.
    work = ctypes.create_string_buffer(4 * 1024 * 1024)
    # Worst-case buffer for LZO1X plus terminator/slack.
    dst_cap = len(src) + len(src)//16 + 1024 + 64
    sb = ctypes.create_string_buffer(src)
    dst = ctypes.create_string_buffer(dst_cap)
    dst_len = ctypes.c_uint(dst_cap)
    rc = LZO.lzo1x_999_compress(sb, len(src), dst, ctypes.byref(dst_len), work)
    if rc != 0:
        raise RuntimeError(f"LZO compression failed (code {rc})")
    return dst.raw[:dst_len.value]

def safe_name(s):
    # Keep filenames portable on Windows.
    bad = '<>:"/\\|?*'
    s = ''.join('_' if c in bad else c for c in s)
    s = s.rstrip('. ')
    return s or "_"

def load_hashes(base):
    result = {}
    roots = [Path("hash_lists"), base / "hash_lists", Path(__file__).resolve().parent / "hash_lists"]
    seen = set()
    for root in roots:
        if not root.exists():
            continue
        for txt in root.rglob("*.txt"):
            if txt in seen:
                continue
            seen.add(txt)
            try:
                for line in txt.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line or line.startswith("#") or "|||" not in line:
                        continue
                    parts = line.split("|||", 2)
                    if len(parts) != 3:
                        continue
                    crc_s, length_s, path_s = parts
                    try:
                        crc = int(crc_s.strip(), 16)
                        length = int(length_s.strip())
                    except ValueError:
                        continue
                    result.setdefault(crc & 0xffffffff, path_s[:length])
            except OSError:
                pass
    return result

def read_archive(path):
    data = Path(path).read_bytes()
    if len(data) < 16:
        raise ValueError("File is too small to be an HVP archive.")
    magic, zero, count, dir_crc = struct.unpack_from("<4I", data, 0)
    if magic != MAGIC:
        raise ValueError(f"Invalid HVP magic: 0x{magic:08X}")
    dir_size = count * ENTRY_SIZE
    if 16 + dir_size > len(data):
        raise ValueError("Directory extends beyond end of file.")
    directory = data[16:16+dir_size]
    actual_crc = zlib.crc32(directory) & 0xffffffff
    if actual_crc != dir_crc:
        print(f"WARNING: directory CRC mismatch: header=0x{dir_crc:08X}, actual=0x{actual_crc:08X}")
    entries = [struct.unpack_from("<6I", directory, i*ENTRY_SIZE) for i in range(count)]
    return data, entries, dir_crc

def build_tree(entries, hash_names):
    # Returns one portable relative path per entry.
    paths = [""] * len(entries)

    def name_for(i):
        h, typ, v1, v2, v3, v4 = entries[i]
        if typ == DIR_TYPE:
            if i == 0:
                return ""
            return safe_name(hash_names.get(h, f"_dir_{i:04d}_{h:08x}"))
        # Files can have known names from hash_lists; otherwise use index/hash.
        known = hash_names.get(h)
        if known:
            # Strip a leading slash so it cannot escape extraction directory.
            known = known.replace("\\", "/").lstrip("/")
            return "/".join(safe_name(x) for x in known.split("/"))
        return f"{i:04d}_{h:08x}.bin"

    def walk(i, parent):
        h, typ, v1, v2, count, first = entries[i]
        if typ != DIR_TYPE:
            paths[i] = parent.rstrip("/")
            return
        here = parent
        if i != 0:
            here = (parent + "/" + name_for(i)).strip("/")
            paths[i] = here
        for j in range(first, first + count):
            if 0 <= j < len(entries):
                child_name = name_for(j)
                if entries[j][1] == DIR_TYPE:
                    walk(j, here)
                else:
                    paths[j] = (here + "/" + child_name).strip("/")

    walk(0, "")
    return paths

def extract(hvp_path, out_dir=None):
    hvp = Path(hvp_path)
    data, entries, header_crc = read_archive(hvp)
    out = Path(out_dir) if out_dir else Path(str(hvp) + "_extracted")
    out.mkdir(parents=True, exist_ok=True)

    hash_names = load_hashes(out)
    paths = build_tree(entries, hash_names)

    manifest = {
        "format": "Obscure2-HVP",
        "source": str(hvp.resolve()),
        "magic": MAGIC,
        "entry_count": len(entries),
        "alignment": ALIGN,
        "entries": []
    }

    extracted = 0
    for i, e in enumerate(entries):
        h, typ, v1, v2, v3, v4 = e
        rel = paths[i]
        item = {
            "index": i, "hash": f"{h:08x}", "type": typ,
            "value1": v1, "value2": v2, "value3": v3, "value4": v4,
            "path": rel
        }
        manifest["entries"].append(item)

        if typ == DIR_TYPE:
            if rel:
                (out / rel).mkdir(parents=True, exist_ok=True)
            continue
        if typ not in (FILE_RAW, FILE_LZO):
            print(f"Skipping unknown entry type {typ} at index {i}")
            continue

        if v3 + v4 > len(data):
            raise ValueError(f"Entry {i} points outside the archive.")
        blob = data[v3:v3+v4]
        if typ == FILE_LZO:
            blob = lzo_decompress(blob, v2)
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        extracted += 1

    (out / "hvp_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"OK: extracted {extracted} files to:")
    print(out)
    print(f"Manifest: {out / 'hvp_manifest.json'}")
    return out

def crc32_file(p):
    c = 0
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            c = zlib.crc32(chunk, c)
    return c & 0xffffffff

def repack(extracted_dir, output_hvp, align=ALIGN):
    root = Path(extracted_dir)
    mf = root / "hvp_manifest.json"
    if not mf.exists():
        raise FileNotFoundError("hvp_manifest.json not found. Extract the HVP first.")
    manifest = json.loads(mf.read_text(encoding="utf-8"))
    entries = manifest["entries"]

    # Prepare file payloads.
    payloads = [None] * len(entries)
    new_entries = []
    for item in entries:
        i = item["index"]
        typ = item["type"]
        h = int(item["hash"], 16)
        v1 = item["value1"]
        v2 = item["value2"]
        v3 = 0
        v4 = 0

        if typ == DIR_TYPE:
            new_entries.append([h, typ, 0, 0, item["value3"], item["value4"]])
            continue

        src = root / item["path"]
        if not src.exists():
            raise FileNotFoundError(f"Missing extracted file for entry {i}: {src}")
        raw = src.read_bytes()

        # value1 is a per-file checksum/metadata field. Keep the original value
        # unless a future format-specific checksum is known; this preserves the
        # original archive exactly when files are unchanged.
        v1 = item["value1"]
        v2 = len(raw)

        if typ == FILE_RAW:
            packed = raw
        elif typ == FILE_LZO:
            packed = lzo_compress(raw)
        else:
            raise ValueError(f"Unsupported entry type {typ} at index {i}")

        payloads[i] = packed
        new_entries.append([h, typ, v1, v2, 0, len(packed)])

    # Directory bytes must be written before data.
    dir_size = len(entries) * ENTRY_SIZE
    data_start = align_up(16 + dir_size, align)
    # Recalculate offsets and create payload area.
    pos = data_start
    for i, item in enumerate(entries):
        if item["type"] == DIR_TYPE:
            continue
        pos = align_up(pos, align)
        new_entries[i][4] = pos
        new_entries[i][5] = len(payloads[i])
        pos += len(payloads[i])

    directory = bytearray()
    for e in new_entries:
        directory += struct.pack("<6I", *e)

    dir_crc = zlib.crc32(directory) & 0xffffffff
    header = struct.pack("<4I", MAGIC, 0, len(entries), dir_crc)

    with open(output_hvp, "wb") as f:
        f.write(header)
        f.write(directory)
        if f.tell() < data_start:
            f.write(b"\x00" * (data_start - f.tell()))
        for i, item in enumerate(entries):
            if item["type"] == DIR_TYPE:
                continue
            target_pos = new_entries[i][4]
            if f.tell() < target_pos:
                f.write(b"\x00" * (target_pos - f.tell()))
            f.write(payloads[i])

    # Verification pass.
    rebuilt = Path(output_hvp).read_bytes()
    _, rebuilt_entries, _ = read_archive(output_hvp)
    for i, item in enumerate(entries):
        if item["type"] == DIR_TYPE:
            continue
        off = rebuilt_entries[i][4]
        sz = rebuilt_entries[i][5]
        blob = rebuilt[off:off+sz]
        if item["type"] == FILE_LZO:
            raw = lzo_decompress(blob, rebuilt_entries[i][3])
        else:
            raw = blob
        expected = (root / item["path"]).read_bytes()
        if raw != expected:
            raise RuntimeError(f"Verification failed for entry {i}: {item['path']}")

    print(f"OK: rebuilt {output_hvp}")
    print(f"Size: {Path(output_hvp).stat().st_size:,} bytes")
    print(f"Entries: {len(entries)}")
    return Path(output_hvp)

def inspect(hvp_path):
    data, entries, crc = read_archive(hvp_path)
    print(f"HVP: {hvp_path}")
    print(f"Size: {len(data):,} bytes")
    print(f"Entries: {len(entries)}")
    print(f"Directory CRC: 0x{crc:08X}")
    from collections import Counter
    print("Types:", dict(Counter(e[1] for e in entries)))
    print()
    for i, e in enumerate(entries):
        h,t,v1,v2,v3,v4 = e
        if t == DIR_TYPE:
            print(f"{i:4d} DIR  hash={h:08x} count={v3} first={v4}")
        else:
            print(f"{i:4d} FILE hash={h:08x} type={t} uncomp={v2:,} off=0x{v3:X} size={v4:,}")


# ---------------------------------------------------------------------------
# Automatic filename recovery
# ---------------------------------------------------------------------------

def load_candidate_names(candidate_roots):
    """Collect filenames from folders and hash-list files.
    HVP/Obscure 2 stores CRC32 of the filename itself (not the full path).
    """
    candidates = {}
    stats = {"files_scanned": 0, "hashlist_lines": 0, "unique_names": 0}

    def add(name, source):
        name = name.strip().replace("\\", "/")
        if not name or name in (".", ".."):
            return
        # Game hashes are case-sensitive; keep the original spelling.
        h = zlib.crc32(name.encode("utf-8")) & 0xffffffff
        candidates.setdefault(h, []).append((name, source))

    for root in candidate_roots:
        root = Path(root)
        if not root.exists():
            continue
        if root.is_file():
            # Treat .txt as a hash list, otherwise use its basename.
            if root.suffix.lower() == ".txt":
                try:
                    for line in root.read_text(encoding="utf-8", errors="replace").splitlines():
                        if not line or line.startswith("#") or "|||" not in line:
                            continue
                        p = line.split("|||", 2)
                        if len(p) != 3:
                            continue
                        try:
                            n = int(p[1])
                        except ValueError:
                            continue
                        add(p[2][:n], str(root))
                        stats["hashlist_lines"] += 1
                except OSError:
                    pass
            else:
                add(root.name, str(root))
            continue

        for p in root.rglob("*"):
            if p.is_file():
                stats["files_scanned"] += 1
                add(p.name, str(p))

    stats["unique_names"] = sum(len(v) for v in candidates.values())
    return candidates, stats

def recover_names(hvp_path, candidate_roots, output=None):
    """Recover names by matching HVP hashes against a candidate corpus."""
    data, entries, _ = read_archive(hvp_path)
    candidates, stats = load_candidate_names(candidate_roots)

    # Directory names can be recovered from the same database.
    rows = []
    matched = 0
    ambiguous = 0

    for i, e in enumerate(entries):
        h, typ, v1, v2, v3, v4 = e
        hits = candidates.get(h, [])
        # Remove duplicate spelling/source pairs.
        unique = []
        seen = set()
        for name, source in hits:
            if name not in seen:
                unique.append((name, source))
                seen.add(name)

        chosen = unique[0][0] if len(unique) == 1 else None
        if chosen:
            matched += 1
        if len(unique) > 1:
            ambiguous += 1

        rows.append({
            "index": i,
            "hash": f"{h:08x}",
            "type": typ,
            "value1": v1,
            "value2": v2,
            "value3": v3,
            "value4": v4,
            "matches": [x[0] for x in unique],
            "chosen": chosen
        })

    result = {
        "archive": str(Path(hvp_path).resolve()),
        "candidate_roots": [str(Path(x).resolve()) for x in candidate_roots],
        "stats": stats,
        "entries": rows
    }

    out = Path(output) if output else Path(str(hvp_path) + "_names.json")
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Candidate names: {stats['unique_names']:,}")
    print(f"Entries matched: {matched:,}/{len(entries):,}")
    print(f"Ambiguous hashes: {ambiguous:,}")
    print(f"Saved: {out}")
    return result

def recover_and_extract(hvp_path, candidate_roots, out_dir=None):
    """Extract with recovered names. Unmatched entries keep hash-based names."""
    hvp = Path(hvp_path)
    data, entries, _ = read_archive(hvp)
    candidates, stats = load_candidate_names(candidate_roots)

    out = Path(out_dir) if out_dir else Path(str(hvp) + "_extracted_named")
    out.mkdir(parents=True, exist_ok=True)

    # Build a filename mapping. Hash collisions are reported and use a safe
    # disambiguated filename instead of silently picking the wrong file.
    manifest = {
        "format": "Obscure2-HVP",
        "source": str(hvp.resolve()),
        "automatic_recovery": True,
        "candidate_roots": [str(Path(x).resolve()) for x in candidate_roots],
        "candidate_stats": stats,
        "entries": []
    }

    def choose_name(i, e):
        h, typ, v1, v2, v3, v4 = e
        hits = []
        seen = set()
        for n, _src in candidates.get(h, []):
            if n not in seen:
                hits.append(n)
                seen.add(n)
        if len(hits) == 1:
            return hits[0], "matched"
        if len(hits) > 1:
            return f"{i:04d}_{h:08x}__AMBIGUOUS__{safe_name(hits[0])}", "ambiguous"
        if typ == DIR_TYPE:
            return f"_dir_{i:04d}_{h:08x}", "unknown"
        return f"{i:04d}_{h:08x}.bin", "unknown"

    # First map directory entries.
    names = {}
    status = {}
    for i, e in enumerate(entries):
        names[i], status[i] = choose_name(i, e)

    paths = [""] * len(entries)

    def walk(i, parent):
        e = entries[i]
        typ = e[1]
        if typ != DIR_TYPE:
            paths[i] = (parent + "/" + names[i]).strip("/")
            return
        here = parent
        if i != 0:
            here = (parent + "/" + names[i]).strip("/")
            paths[i] = here
        first, count = e[5], e[4]
        for j in range(first, first + count):
            if 0 <= j < len(entries):
                if entries[j][1] == DIR_TYPE:
                    walk(j, here)
                else:
                    paths[j] = (here + "/" + names[j]).strip("/")

    walk(0, "")

    matched_files = 0
    for i, e in enumerate(entries):
        h, typ, v1, v2, v3, v4 = e
        item = {
            "index": i, "hash": f"{h:08x}", "type": typ,
            "value1": v1, "value2": v2, "value3": v3, "value4": v4,
            "path": paths[i], "name_status": status[i]
        }
        manifest["entries"].append(item)

        if typ == DIR_TYPE:
            if paths[i]:
                (out / paths[i]).mkdir(parents=True, exist_ok=True)
            continue

        blob = data[v3:v3+v4]
        if typ == FILE_LZO:
            blob = lzo_decompress(blob, v2)
        target = out / paths[i]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        if status[i] == "matched":
            matched_files += 1

    (out / "hvp_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Named extraction complete: {matched_files}/{len(entries)-3} files matched.")
    print(f"Output: {out}")
    return out

# ---------------------------------------------------------------------------
# CLI extension
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Obscure 2 HVP extractor/repacker with automatic filename recovery")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("extract", help="Extract an HVP")
    p.add_argument("hvp")
    p.add_argument("output", nargs="?")

    p = sub.add_parser("repack", help="Repack an extracted HVP folder")
    p.add_argument("folder")
    p.add_argument("output")

    p = sub.add_parser("inspect", help="Show HVP structure")
    p.add_argument("hvp")

    p = sub.add_parser("recover", help="Match HVP hashes against folders/hash lists")
    p.add_argument("hvp")
    p.add_argument("candidates", nargs="+", help="Game folder(s) or hash-list .txt files")
    p.add_argument("-o", "--output", help="Output JSON")

    p = sub.add_parser("extract-named", help="Recover names and extract in one step")
    p.add_argument("hvp")
    p.add_argument("candidates", nargs="+", help="Game folder(s) or hash-list .txt files")
    p.add_argument("-o", "--output", help="Output directory")

    args = ap.parse_args()
    try:
        if args.cmd == "extract":
            extract(args.hvp, args.output)
        elif args.cmd == "repack":
            repack(args.folder, args.output)
        elif args.cmd == "inspect":
            inspect(args.hvp)
        elif args.cmd == "recover":
            recover_names(args.hvp, args.candidates, args.output)
        elif args.cmd == "extract-named":
            recover_and_extract(args.hvp, args.candidates, args.output)
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
