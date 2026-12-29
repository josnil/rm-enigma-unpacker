#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Enigma Virtual Box / RPG Maker (NW.js) generic virtual-filesystem unpacker.

Pure Python 3 standard library, zero external dependencies.
Format references:
  - Enigma Virtual Box TOC layout (evbunpack by mos9527, Apache-2.0)
  - aPLib decompression adapted from aplib by Sandor Nemes (snemes/aplib)

Usage:
  python rm_enigma_unpack.py -l  TheWorld.exe
  python rm_enigma_unpack.py     TheWorld.exe  ./www
  python rm_enigma_unpack.py     packed.exe    ./out --legacy
  python rm_enigma_unpack.py     package.evb   ./out --offset 0

Notes:
  - Extracts the embedded virtual filesystem (typically the game's www/ folder).
  - Does not restore the host PE executable (only VFS extraction).
  - Modern (EVB 9.7x/10.7x/11.x) and legacy (7.8x/6.x) TOC layouts are supported.
  - Both stored (raw) and aPLib-compressed files are supported.
"""

import argparse
from mmap import mmap, ACCESS_READ
import os
import struct
import sys

EVB_MAGIC = b"EVB\x00"
NODE_TYPE_MAIN = 0
NODE_TYPE_FILE = 2
NODE_TYPE_FOLDER = 3
FOLDER_ALTNAMES = {"%DEFAULT FOLDER%": ""}

# EVB_PACK_HEADER = 4s signature + 60s reserved
PACK_HEADER_SIZE = 64
# EVB_HEADER_NODE / EVB_NODE_MAIN = I size, 8s reserved, I objects_count
HEADER_NODE_FMT = "<I8sI"
HEADER_NODE_SIZE = struct.calcsize(HEADER_NODE_FMT)  # 16
# EVB_NODE_OPTIONAL_FILE (modern)
OPTIONAL_FILE_FMT = "<2sI4s8s8s8s15sI"
OPTIONAL_FILE_SIZE = struct.calcsize(OPTIONAL_FILE_FMT)  # 53
# EVB_NODE_OPTIONAL_PE_FILE (legacy)
OPTIONAL_LEGACY_FILE_FMT = "<2sI4s8s8s8s7sI4s"
OPTIONAL_LEGACY_FILE_SIZE = struct.calcsize(OPTIONAL_LEGACY_FILE_FMT)  # 49
# EVB_CHUNK_BLOCK = I size, I reserved
CHUNK_BLOCK_FMT = "<II"
CHUNK_BLOCK_SIZE = struct.calcsize(CHUNK_BLOCK_FMT)  # 8


class APLibError(RuntimeError):
    pass


class APLibDecompressor:
    """Minimal pure-Python aPLib decoder (raw stream)."""

    __slots__ = ("source", "destination", "tag", "bitcount", "max_size")

    def __init__(self, source, max_size=None):
        self.source = source
        self.destination = bytearray()
        self.tag = 0
        self.bitcount = 0
        self.max_size = max_size

    def getbit(self):
        self.bitcount -= 1
        if self.bitcount < 0:
            b = self.source.read(1)
            if not b:
                raise IndexError("truncated aPLib tag")
            self.tag = b[0]
            self.bitcount = 7
        bit = (self.tag >> 7) & 1
        self.tag = (self.tag << 1) & 0xFF
        return bit

    def getgamma(self):
        result = 1
        while True:
            result = (result << 1) + self.getbit()
            if result > 0xFFFFFFFF:
                raise IndexError("gamma overflow")
            if not self.getbit():
                return result

    def append_byte(self, value):
        if self.max_size is not None and len(self.destination) >= self.max_size:
            raise APLibError("decompressed data exceeds max_size")
        self.destination.append(value)

    def copy_match(self, offs, length):
        dst = self.destination
        if offs <= 0 or offs > len(dst):
            raise IndexError("invalid match offset")
        if self.max_size is not None and len(dst) + length > self.max_size:
            raise APLibError("decompressed data exceeds max_size")
        for _ in range(length):
            dst.append(dst[-offs])

    def depack(self, expected_size=None):
        limit = expected_size if expected_size is not None else self.max_size
        r0 = -1
        lwm = 0
        try:
            first = self.source.read(1)
            if not first:
                raise IndexError("truncated aPLib stream")
            self.append_byte(first[0])
            while True:
                if self.getbit():
                    if self.getbit():
                        if self.getbit():
                            offs = 0
                            for _ in range(4):
                                offs = (offs << 1) + self.getbit()
                            if offs:
                                self.copy_match(offs, 1)
                            else:
                                self.append_byte(0)
                            lwm = 0
                        else:
                            b = self.source.read(1)
                            if not b:
                                raise IndexError("truncated literal/end marker")
                            offs = b[0]
                            length = 2 + (offs & 1)
                            offs >>= 1
                            if offs:
                                self.copy_match(offs, length)
                            else:
                                break  # end marker
                            r0 = offs
                            lwm = 1
                    else:
                        offs = self.getgamma()
                        if lwm == 0 and offs == 2:
                            offs = r0
                            length = self.getgamma()
                            self.copy_match(offs, length)
                        else:
                            if lwm == 0:
                                offs -= 3
                            else:
                                offs -= 2
                            offs <<= 8
                            b = self.source.read(1)
                            if not b:
                                raise IndexError("truncated offset byte")
                            offs += b[0]
                            length = self.getgamma()
                            if offs >= 32000:
                                length += 1
                            if offs >= 1280:
                                length += 1
                            if offs < 128:
                                length += 2
                            self.copy_match(offs, length)
                            r0 = offs
                            lwm = 1
                else:
                    b = self.source.read(1)
                    if not b:
                        raise IndexError("truncated verbatim byte")
                    self.append_byte(b[0])
                    lwm = 0
                if limit is not None and len(self.destination) >= limit:
                    break
        except (TypeError, IndexError, ValueError) as exc:
            if limit is None or len(self.destination) != limit:
                raise APLibError("aPLib decompression error: %s" % exc)
        return bytes(self.destination)


def aplib_decompress(data, expected_size=None):
    from io import BytesIO

    return APLibDecompressor(BytesIO(data), max_size=expected_size).depack(expected_size)


def read_named_node(fd):
    buf = bytearray()
    while True:
        p = fd.read(2)
        if len(p) != 2:
            raise struct.error("truncated named node")
        if p[0] == 0 and p[1] == 0:
            break
        buf.extend(p)
    t = fd.read(1)
    if len(t) != 1:
        raise struct.error("missing node type")
    return bytes(buf).decode("utf-16-le"), t[0], fd.tell()


def read_header_node(fd):
    raw = fd.read(HEADER_NODE_SIZE)
    if len(raw) != HEADER_NODE_SIZE:
        raise struct.error("truncated header node")
    size, _, objects_count = struct.unpack(HEADER_NODE_FMT, raw)
    return size, objects_count


def modern_tree(fd):
    """EVB 9.7x/10.7x/11.x: TOC and payload are separate regions."""
    hdr = fd.read(PACK_HEADER_SIZE)
    if len(hdr) != PACK_HEADER_SIZE or hdr[:4] != EVB_MAGIC:
        raise ValueError("invalid EVB pack header")
    main_size, main_count = read_header_node(fd)
    abs_offset = fd.tell() + main_size - 12
    fd.seek(-1, 1)  # main node's last byte overlaps first header node
    yield {"type": NODE_TYPE_MAIN, "objects_count": main_count}
    max_objects = 0
    current_objects = 0
    while True:
        try:
            header_size, objects_count = read_header_node(fd)
            name, ntype, _ = read_named_node(fd)
        except (struct.error, UnicodeDecodeError):
            return
        node = {
            "size": header_size,
            "objects_count": objects_count,
            "name": name,
            "type": ntype,
        }
        if ntype == NODE_TYPE_FILE:
            raw = fd.read(OPTIONAL_FILE_SIZE)
            if len(raw) != OPTIONAL_FILE_SIZE:
                return
            fields = struct.unpack(OPTIONAL_FILE_FMT, raw)
            node["original_size"] = fields[1]
            node["stored_size"] = fields[7]
            node["offset"] = abs_offset
            abs_offset += node["stored_size"]
            current_objects += 1
        elif ntype == NODE_TYPE_FOLDER:
            fd.seek(25, 1)
            max_objects += objects_count
            current_objects += 1
        else:
            return
        yield node
        if max_objects > 0 and current_objects > max_objects:
            return


def legacy_tree(fd):
    """EVB 6.x/7.8x: file payload immediately follows each file's TOC node."""
    hdr = fd.read(PACK_HEADER_SIZE)
    if len(hdr) != PACK_HEADER_SIZE or hdr[:4] != EVB_MAGIC:
        raise ValueError("invalid EVB pack header")
    max_objects = 0
    current_objects = 0
    first = True
    while True:
        origin = fd.tell()
        try:
            header_size, objects_count = read_header_node(fd)
            name, ntype, _ = read_named_node(fd)
        except (struct.error, UnicodeDecodeError):
            return
        node = {
            "size": header_size,
            "objects_count": objects_count,
            "name": name,
            "type": ntype,
        }
        if ntype == NODE_TYPE_FILE:
            fd.seek(origin + header_size + 4 - OPTIONAL_LEGACY_FILE_SIZE)
            raw = fd.read(OPTIONAL_LEGACY_FILE_SIZE)
            if len(raw) != OPTIONAL_LEGACY_FILE_SIZE:
                return
            fields = struct.unpack(OPTIONAL_LEGACY_FILE_FMT, raw)
            node["original_size"] = fields[1]
            node["stored_size"] = fields[7]
            node["offset"] = fd.tell()
            fd.seek(node["stored_size"], 1)
            current_objects += 1
        elif ntype == NODE_TYPE_FOLDER:
            fd.seek(origin + header_size + 4)
            max_objects += objects_count
            current_objects += 1
        elif ntype == NODE_TYPE_MAIN and first:
            fd.seek(origin + header_size + 4)
            first = False
            yield node
            continue
        else:
            return
        yield node
        if max_objects > 0 and current_objects > max_objects:
            return


def safe_relpath(name):
    if "/" in name or "\\" in name or ":" in name or name in (".", "..") or "\x00" in name:
        raise ValueError("unsafe node name: %r" % name)
    return name


def extract_file(fd, node, out_path, quiet=False):
    rsize = node["original_size"]
    ssize = node["stored_size"]
    offset = node["offset"]
    fd.seek(offset)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "wb") as out:
        if rsize == ssize:
            remaining = ssize
            while remaining > 0:
                chunk = fd.read(min(65536, remaining))
                if not chunk:
                    raise IOError("unexpected EOF at 0x%x" % fd.tell())
                out.write(chunk)
                remaining -= len(chunk)
            return
        # aPLib compressed: chunk table + per-chunk compressed blocks
        raw_blk = fd.read(CHUNK_BLOCK_SIZE)
        if len(raw_blk) != CHUNK_BLOCK_SIZE:
            raise IOError("truncated chunk block header")
        blk_size, _ = struct.unpack(CHUNK_BLOCK_FMT, raw_blk)
        table_bytes = blk_size - CHUNK_BLOCK_SIZE
        table = fd.read(table_bytes)
        if len(table) != table_bytes:
            raise IOError("truncated chunk table")
        # 12-byte stride: (chunk_size, total_size, padding); final entry may be 4 bytes
        chunk_sizes = [
            struct.unpack_from("<I", table, i)[0] for i in range(0, len(table), 12)
        ]
        payload_end = offset + ssize
        written = 0
        for csize in chunk_sizes:
            if csize <= 0 or fd.tell() >= payload_end:
                break
            data = fd.read(min(csize, payload_end - fd.tell()))
            unpacked = aplib_decompress(data, max(0, rsize - written) or None)
            out.write(unpacked)
            written += len(unpacked)
            if not quiet:
                sys.stderr.write(
                    "\r  decompress %s: %d/%d bytes" % (os.path.basename(out_path), written, rsize)
                )
        if written != rsize:
            raise IOError("size mismatch for %s: got %d, expected %d" % (out_path, written, rsize))
        if not quiet:
            sys.stderr.write("\r" + " " * 72 + "\r")


def locate_magic(fd, file_size, start=0):
    with mmap(fd.fileno(), length=0, offset=0, access=ACCESS_READ) as mm:
        pos = mm.find(EVB_MAGIC, start)
    return pos if pos >= 0 else -1


def is_evb_pe(path):
    try:
        with open(path, "rb") as f:
            head = f.read(0x1000)
        if head[:2] != b"MZ":
            return False
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        nsec = struct.unpack_from("<H", head, pe + 6)[0]
        optsz = struct.unpack_from("<H", head, pe + 20)[0]
        names = []
        for i in range(nsec):
            off = pe + 24 + optsz + i * 40
            names.append(head[off : off + 8].rstrip(b"\0"))
        return any(n.startswith(b".enigma1") for n in names)
    except Exception:
        return False


def iter_nodes(fd, magic_pos, legacy=False):
    fd.seek(magic_pos)
    nodes = legacy_tree(fd) if legacy else modern_tree(fd)
    for item in nodes:
        yield item


def unpack(file_path, out_dir, legacy=False, listing_only=False, magic_start=0, quiet=False):
    file_size = os.path.getsize(file_path)
    with open(file_path, "rb") as fd:
        magic_pos = locate_magic(fd, file_size, magic_start)
        if magic_pos < 0:
            raise ValueError("EVB\\x00 signature not found; not an Enigma Virtual Box package")

        def traverse(node_iter, prefix, node, depth, stats):
            name = FOLDER_ALTNAMES.get(node["name"], node["name"]) if node["type"] == NODE_TYPE_FOLDER else node["name"]
            rel = safe_relpath(name)
            path = os.path.normpath(os.path.join(prefix, rel))
            if not listing_only:
                if node["type"] == NODE_TYPE_FILE:
                    extract_file(fd, node, path, quiet=quiet)
                    stats["files"] += 1
                    stats["bytes"] += node["original_size"]
                else:
                    os.makedirs(path, exist_ok=True)
            if not quiet or listing_only:
                kind = "DIR " if node["type"] == NODE_TYPE_FOLDER else "FILE"
                sys.stdout.write("%s%s  %s\n" % ("  " * depth, kind, path))
            if node["type"] == NODE_TYPE_FOLDER:
                for _ in range(node["objects_count"]):
                    child = next(node_iter)
                    traverse(node_iter, path, child, depth + 1, stats)

        def run_tree(use_legacy):
            # Materialize the whole TOC before extracting: extraction seeks fd to
            # payload offsets, which would otherwise corrupt sequential TOC reads.
            node_iter = iter(list(iter_nodes(fd, magic_pos, legacy=use_legacy)))
            main = next(node_iter)
            stats = {"files": 0, "bytes": 0}
            for _ in range(main["objects_count"]):
                traverse(node_iter, out_dir, next(node_iter), 0, stats)
            return stats

        stats = None
        last_err = None
        modes = [legacy] if legacy else [False, True]
        for mode in modes:
            try:
                stats = run_tree(mode)
                if not quiet:
                    sys.stderr.write(
                        "\nMode=%s  files=%d  bytes=%d (%.2f MiB)\n"
                        % ("legacy" if mode else "modern", stats["files"], stats["bytes"], stats["bytes"] / 1048576)
                    )
                return stats
            except (StopIteration, ValueError, IOError, OSError, struct.error, IndexError, APLibError) as exc:
                last_err = exc
                if not quiet:
                    sys.stderr.write("[%s mode failed: %s]\n" % ("legacy" if mode else "modern", exc))
        raise RuntimeError("failed to parse EVB filesystem: %s" % last_err)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Enigma Virtual Box VFS unpacker (RM / NW.js www extractor), zero dependencies"
    )
    parser.add_argument("file", nargs="?", help="EVB-packed .exe or standalone .evb package")
    parser.add_argument("output", nargs="?", default=".", help="output directory")
    parser.add_argument("-l", "--list", action="store_true", help="list TOC only, do not extract")
    parser.add_argument("--legacy", action="store_true", help="force legacy (6.x/7.8x) TOC layout")
    parser.add_argument("--offset", type=int, default=0, help="byte offset to start searching for EVB\\0")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress per-file output")
    parser.add_argument("--info", action="store_true", help="print detected package info and exit")
    parser.add_argument("--self-test", action="store_true", help="run built-in aPLib decoder self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        vec = b"T\x00he quick\xecb\x0erown\xcef\xaex\x80jumps\xed\xe4veur\x60t?lazy\xead\xfeg\xc0\x00"
        out = aplib_decompress(vec, 43)
        assert out == b"The quick brown fox jumps over the lazy dog", repr(out)
        print("aPLib self-test PASS")
        return 0

    if args.file is None:
        parser.error("file is required unless --self-test is given")
    pe = is_evb_pe(args.file)
    if args.info:
        size = os.path.getsize(args.file)
        with open(args.file, "rb") as f:
            magic = locate_magic(f, size, args.offset)
        print("file       : %s" % args.file)
        print("size       : %d bytes (%.2f MiB)" % (size, size / 1048576))
        print(".enigma1   : %s" % ("yes" if pe else "no"))
        print("EVB magic  : %s" % ("0x%x" % magic if magic >= 0 else "not found"))
        return 0

    if not pe and args.offset == 0 and not args.file.lower().endswith(".evb"):
        print("warning: no .enigma1 PE section found; trying raw EVB signature scan", file=sys.stderr)
    if not args.list:
        os.makedirs(args.output, exist_ok=True)
    stats = unpack(
        args.file,
        args.output,
        legacy=args.legacy,
        listing_only=args.list,
        magic_start=args.offset,
        quiet=args.quiet,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
