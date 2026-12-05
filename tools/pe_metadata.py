#!/usr/bin/env python3
"""Inspect a PE image without executing it or depending on game files."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import sys


class PEError(ValueError):
    """The input is not a complete, supported PE image."""


def u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise PEError(f"truncated 16-bit value at file offset 0x{offset:x}")
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise PEError(f"truncated 32-bit value at file offset 0x{offset:x}")
    return struct.unpack_from("<I", data, offset)[0]


def span(data: bytes, offset: int, size: int, label: str) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise PEError(f"truncated {label} at file offset 0x{offset:x}")
    return data[offset : offset + size]


def c_string(data: bytes, offset: int, label: str) -> str:
    end = data.find(b"\0", offset, min(len(data), offset + 4096))
    if offset < 0 or end < 0:
        raise PEError(f"unterminated {label} at file offset 0x{offset:x}")
    return data[offset:end].decode("ascii", errors="replace")


class PEImage:
    def __init__(self, data: bytes):
        self.data = data
        if span(data, 0, 2, "DOS signature") != b"MZ":
            raise PEError("missing DOS MZ signature")
        self.pe_offset = u32(data, 0x3C)
        if span(data, self.pe_offset, 4, "PE signature") != b"PE\0\0":
            raise PEError("missing PE signature")
        coff = self.pe_offset + 4
        self.machine, self.section_count, self.timestamp, _, _, optional_size, self.characteristics = struct.unpack(
            "<HHIIIHH", span(data, coff, 20, "COFF header")
        )
        self.optional_offset = coff + 20
        optional = span(data, self.optional_offset, optional_size, "optional header")
        self.optional_magic = u16(optional, 0)
        if self.optional_magic == 0x10B:
            self.format = "PE32"
            self.image_base = u32(optional, 28)
            directories_offset = 96
            count_offset = 92
            self.pointer_size = 4
            self.ordinal_flag = 0x80000000
        elif self.optional_magic == 0x20B:
            self.format = "PE32+"
            self.image_base = struct.unpack_from("<Q", optional, 24)[0]
            directories_offset = 112
            count_offset = 108
            self.pointer_size = 8
            self.ordinal_flag = 0x8000000000000000
        else:
            raise PEError(f"unsupported optional header magic 0x{self.optional_magic:04x}")
        if optional_size < directories_offset:
            raise PEError("optional header is too short for data directories")
        self.entry_rva = u32(optional, 16)
        self.image_size = u32(optional, 56)
        self.headers_size = u32(optional, 60)
        self.subsystem = u16(optional, 68)
        self.directory_count = min(u32(optional, count_offset), (optional_size - directories_offset) // 8)
        self.directory_offset = self.optional_offset + directories_offset
        self.sections = []
        section_offset = self.optional_offset + optional_size
        for index in range(self.section_count):
            raw = span(data, section_offset + index * 40, 40, "section header")
            name = raw[:8].split(b"\0", 1)[0].decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", raw, 8)
            characteristics = struct.unpack_from("<I", raw, 36)[0]
            self.sections.append({
                "name": name,
                "virtual_address": virtual_address,
                "virtual_size": virtual_size,
                "raw_offset": raw_pointer,
                "raw_size": raw_size,
                "characteristics": f"0x{characteristics:08x}",
            })

    def directory(self, index: int) -> tuple[int, int]:
        if index >= self.directory_count:
            return (0, 0)
        offset = self.directory_offset + index * 8
        return (u32(self.data, offset), u32(self.data, offset + 4))

    def rva_offset(self, rva: int, size: int = 1) -> int:
        if rva < self.headers_size and rva + size <= len(self.data):
            return rva
        for section in self.sections:
            start = section["virtual_address"]
            raw_size = section["raw_size"]
            virtual_size = max(section["virtual_size"], raw_size)
            if start <= rva and rva + size <= start + virtual_size:
                delta = rva - start
                if delta + size > raw_size:
                    raise PEError(f"RVA 0x{rva:x} points into uninitialized data")
                return section["raw_offset"] + delta
        raise PEError(f"RVA 0x{rva:x} does not map to a file section")

    def string_rva(self, rva: int, label: str) -> str:
        return c_string(self.data, self.rva_offset(rva), label)

    def thunk_names(self, rva: int, label: str) -> list[str]:
        names = []
        step = self.pointer_size
        for index in range(min(65536, len(self.data) // step)):
            offset = self.rva_offset(rva + index * step, step)
            value = int.from_bytes(span(self.data, offset, step, label), "little")
            if value == 0:
                return names
            if value & self.ordinal_flag:
                names.append(f"#{value & 0xFFFF}")
            else:
                name_offset = self.rva_offset(value & (self.ordinal_flag - 1), 2)
                names.append(c_string(self.data, name_offset + 2, f"{label} name"))
        raise PEError(f"unterminated {label} table")

    def imports(self) -> tuple[list[dict], list[dict]]:
        normal = []
        rva, size = self.directory(1)
        if rva:
            start = self.rva_offset(rva, min(size, 20))
            for index in range(min(size // 20, 65536)):
                offset = start + index * 20
                original, _, _, name_rva, first = struct.unpack("<IIIII", span(self.data, offset, 20, "import descriptor"))
                if not (original or name_rva or first):
                    break
                normal.append({"module": self.string_rva(name_rva, "import module"),
                               "symbols": self.thunk_names(original or first, "import thunk")})
            else:
                raise PEError("unterminated import descriptor table")
        delayed = []
        rva, size = self.directory(13)
        if rva:
            start = self.rva_offset(rva, min(size, 32))
            for index in range(min(size // 32, 65536)):
                offset = start + index * 32
                values = struct.unpack("<IIIIIIII", span(self.data, offset, 32, "delay import descriptor"))
                attributes, name_value, _, _, int_value, _, _, _ = values
                if not (attributes or name_value or int_value):
                    break
                if attributes & 1:
                    name_rva, int_rva = name_value, int_value
                else:
                    name_rva, int_rva = name_value - self.image_base, int_value - self.image_base
                delayed.append({"module": self.string_rva(name_rva, "delay import module"),
                                "symbols": self.thunk_names(int_rva, "delay import thunk")})
            else:
                raise PEError("unterminated delay import descriptor table")
        return normal, delayed

    def exports(self) -> list[dict]:
        rva, size = self.directory(0)
        if not rva or size < 40:
            return []
        offset = self.rva_offset(rva, 40)
        values = struct.unpack("<IIHHIIIIIII", span(self.data, offset, 40, "export directory"))
        _, _, _, _, _, ordinal_base, function_count, name_count, functions_rva, names_rva, ordinals_rva = values
        if function_count > 1_000_000 or name_count > function_count:
            raise PEError("unreasonable export table size")
        names_by_index = {}
        if name_count:
            names_offset = self.rva_offset(names_rva, name_count * 4)
            ordinals_offset = self.rva_offset(ordinals_rva, name_count * 2)
            for index in range(name_count):
                name_rva = u32(self.data, names_offset + index * 4)
                ordinal_index = u16(self.data, ordinals_offset + index * 2)
                names_by_index[ordinal_index] = self.string_rva(name_rva, "export name")
        function_offset = self.rva_offset(functions_rva, function_count * 4) if function_count else 0
        result = []
        for index in range(function_count):
            function_rva = u32(self.data, function_offset + index * 4)
            if function_rva:
                result.append({"ordinal": ordinal_base + index, "name": names_by_index.get(index),
                               "rva": f"0x{function_rva:08x}"})
        return result

    def report(self, path: Path) -> dict:
        imports, delay_imports = self.imports()
        machine_names = {0x014C: "I386 x86", 0x8664: "AMD64 x86-64", 0x01C0: "ARM", 0x01C4: "ARMv7", 0xAA64: "ARM64"}
        subsystem_names = {2: "Windows GUI", 3: "Windows console", 10: "EFI application"}
        return {
            "path_name": path.name,
            "size_bytes": len(self.data),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "machine": {"code": f"0x{self.machine:04x}", "name": machine_names.get(self.machine, "unknown")},
            "optional_header": {"magic": f"0x{self.optional_magic:04x}", "format": self.format},
            "coff_timestamp_utc": datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat(),
            "image_base": f"0x{self.image_base:08x}",
            "entry_point_rva": f"0x{self.entry_rva:08x}",
            "entry_point_va": f"0x{self.image_base + self.entry_rva:08x}",
            "size_of_image": self.image_size,
            "subsystem": {"code": self.subsystem, "name": subsystem_names.get(self.subsystem, "other")},
            "characteristics": f"0x{self.characteristics:04x}",
            "sections": self.sections,
            "imports": imports,
            "delay_imports": delay_imports,
            "exports": self.exports(),
        }


def verify_manifest(report: dict, manifest_path: Path, member_path: str) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected = next((item for item in manifest.get("pe_files", []) if item.get("member_path") == member_path), None)
    if expected is None:
        raise PEError(f"{member_path!r} is absent from {manifest_path}")
    checks = {
        "size_bytes": expected.get("size_bytes"),
        "sha256": expected.get("sha256"),
        "machine.code": expected.get("machine", {}).get("code"),
        "optional_header.magic": expected.get("optional_header", {}).get("magic"),
    }
    actual = {
        "size_bytes": report["size_bytes"],
        "sha256": report["sha256"],
        "machine.code": report["machine"]["code"],
        "optional_header.magic": report["optional_header"]["magic"],
    }
    for field, value in checks.items():
        if actual[field] != value:
            raise PEError(f"{field} mismatch: expected {value!r}, got {actual[field]!r}")
    expected_modules = expected.get("import_modules", [])
    actual_modules = [item["module"] for item in report["imports"]]
    if actual_modules != expected_modules:
        raise PEError("import module list differs from the private inventory")
    expected_delay = expected.get("delay_import_modules", [])
    actual_delay = [item["module"] for item in report["delay_imports"]]
    if actual_delay != expected_delay:
        raise PEError("delay import module list differs from the private inventory")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="PE image to inspect; never executed")
    parser.add_argument("--manifest", type=Path, help="Optional private inventory JSON to compare against")
    parser.add_argument("--member-path", help="Exact PE member_path in the inventory")
    parser.add_argument("--output", type=Path, help="Write the JSON report to this path")
    args = parser.parse_args()
    if bool(args.manifest) != bool(args.member_path):
        parser.error("--manifest and --member-path must be supplied together")
    try:
        data = args.input.read_bytes()
        report = PEImage(data).report(args.input)
        if args.manifest:
            verify_manifest(report, args.manifest, args.member_path)
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0
    except (OSError, PEError, json.JSONDecodeError) as error:
        print(f"PE inspection failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
