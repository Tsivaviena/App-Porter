from __future__ import annotations

import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Optional

try:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    HAS_PYELFTOOLS = True
except ImportError:
    HAS_PYELFTOOLS = False

_ELF_MAGIC = b"\x7fELF"
_DT_NULL = 0
_DT_NEEDED = 1
_DT_SONAME = 14
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_MAX_SECTION_BYTES = 8 * 1024 * 1024  # 8 MiB safety cap for .dynstr / .dynamic

_MACHINE_TO_ABI = {
    183: "arm64-v8a",
    40: "armeabi-v7a",
    62: "x86_64",
    3: "x86",
}


@dataclass
class ElfInfo:
    needed: list[str] = field(default_factory=list)
    soname: Optional[str] = None
    abi: Optional[str] = None
    is_64bit: bool = True


def _read_c_string(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _parse_dynamic_from_sections(
    sections: list[tuple[int, int, int, int]],
    is_64: bool,
    endian: str,
    read_slice,
) -> tuple[list[str], Optional[str]]:
    needed: list[str] = []
    soname: Optional[str] = None
    for sh_type, sh_offset, sh_size, sh_link in sections:
        if sh_type != _SHT_DYNAMIC:
            continue
        if sh_link >= len(sections):
            continue
        str_type, str_off, str_size, _ = sections[sh_link]
        if str_type != _SHT_STRTAB:
            continue
        if sh_size > _MAX_SECTION_BYTES or str_size > _MAX_SECTION_BYTES:
            continue
        dyn_bytes = read_slice(sh_offset, sh_size)
        strtab = read_slice(str_off, str_size)
        if not dyn_bytes or not strtab:
            continue
        entry_fmt = endian + ("qQ" if is_64 else "iI")
        entry_size = struct.calcsize(entry_fmt)
        for off in range(0, len(dyn_bytes) - entry_size + 1, entry_size):
            d_tag, d_val = struct.unpack_from(entry_fmt, dyn_bytes, off)
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_NEEDED:
                name = _read_c_string(strtab, d_val)
                if name and name not in needed:
                    needed.append(name)
            elif d_tag == _DT_SONAME:
                name = _read_c_string(strtab, d_val)
                if name:
                    soname = name
        break
    return needed, soname


def parse_elf_bytes(data: bytes) -> ElfInfo:
    """Zero-dependency ELF DT_NEEDED, DT_SONAME, and ABI parser (32-bit & 64-bit)."""
    info = ElfInfo()
    if len(data) < 52 or data[:4] != _ELF_MAGIC:
        return info

    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
    if not endian or ei_class not in (1, 2):
        return info

    is_64 = ei_class == 2
    info.is_64bit = is_64

    try:
        if is_64:
            if len(data) < 64:
                return info
            e_machine = struct.unpack_from(endian + "H", data, 18)[0]
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 58)
        else:
            e_machine = struct.unpack_from(endian + "H", data, 18)[0]
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", data, 46)
    except struct.error:
        return info

    info.abi = _MACHINE_TO_ABI.get(e_machine)
    if e_shoff == 0 or e_shnum == 0 or e_shnum > 4096:
        return info

    sections: list[tuple[int, int, int, int]] = []
    for i in range(e_shnum):
        pos = e_shoff + i * e_shentsize
        try:
            if is_64:
                if pos + 64 > len(data):
                    break
                sh_type = struct.unpack_from(endian + "I", data, pos + 4)[0]
                sh_offset = struct.unpack_from(endian + "Q", data, pos + 24)[0]
                sh_size = struct.unpack_from(endian + "Q", data, pos + 32)[0]
                sh_link = struct.unpack_from(endian + "I", data, pos + 40)[0]
            else:
                if pos + 40 > len(data):
                    break
                sh_type = struct.unpack_from(endian + "I", data, pos + 4)[0]
                sh_offset = struct.unpack_from(endian + "I", data, pos + 16)[0]
                sh_size = struct.unpack_from(endian + "I", data, pos + 20)[0]
                sh_link = struct.unpack_from(endian + "I", data, pos + 24)[0]
            sections.append((sh_type, sh_offset, sh_size, sh_link))
        except struct.error:
            break

    info.needed, info.soname = _parse_dynamic_from_sections(
        sections,
        is_64,
        endian,
        lambda off, sz: data[off : off + sz] if off + sz <= len(data) else b"",
    )
    return info


def parse_elf_stream(handle: BinaryIO, file_size: int) -> ElfInfo:
    """Fast seek-based ELF parser: reads only header, section table, .dynamic and .dynstr."""
    info = ElfInfo()
    if file_size < 52:
        return info
    handle.seek(0)
    ehdr = handle.read(64)
    if len(ehdr) < 52 or ehdr[:4] != _ELF_MAGIC:
        return info

    ei_class = ehdr[4]
    ei_data = ehdr[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
    if not endian or ei_class not in (1, 2):
        return info

    is_64 = ei_class == 2
    info.is_64bit = is_64

    try:
        if is_64:
            if len(ehdr) < 64:
                return info
            e_machine = struct.unpack_from(endian + "H", ehdr, 18)[0]
            e_shoff = struct.unpack_from(endian + "Q", ehdr, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", ehdr, 58)
        else:
            e_machine = struct.unpack_from(endian + "H", ehdr, 18)[0]
            e_shoff = struct.unpack_from(endian + "I", ehdr, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", ehdr, 46)
    except struct.error:
        return info

    info.abi = _MACHINE_TO_ABI.get(e_machine)
    min_ent = 64 if is_64 else 40
    if e_shoff == 0 or e_shnum == 0 or e_shnum > 4096 or e_shentsize < min_ent:
        return info

    table_size = e_shnum * e_shentsize
    if e_shoff + table_size > file_size:
        return info

    handle.seek(e_shoff)
    table = handle.read(table_size)
    if len(table) < table_size:
        return info

    sections: list[tuple[int, int, int, int]] = []
    for i in range(e_shnum):
        pos = i * e_shentsize
        if is_64:
            sh_type = struct.unpack_from(endian + "I", table, pos + 4)[0]
            sh_offset = struct.unpack_from(endian + "Q", table, pos + 24)[0]
            sh_size = struct.unpack_from(endian + "Q", table, pos + 32)[0]
            sh_link = struct.unpack_from(endian + "I", table, pos + 40)[0]
        else:
            sh_type = struct.unpack_from(endian + "I", table, pos + 4)[0]
            sh_offset = struct.unpack_from(endian + "I", table, pos + 16)[0]
            sh_size = struct.unpack_from(endian + "I", table, pos + 20)[0]
            sh_link = struct.unpack_from(endian + "I", table, pos + 24)[0]
        sections.append((sh_type, sh_offset, sh_size, sh_link))

    def _read_slice(off: int, sz: int) -> bytes:
        if off < 0 or sz < 0 or off + sz > file_size:
            return b""
        handle.seek(off)
        return handle.read(sz)

    info.needed, info.soname = _parse_dynamic_from_sections(sections, is_64, endian, _read_slice)
    return info


def read_elf_info(so_path: Path) -> ElfInfo:
    """Read ELF metadata via fast seek-based parser, with pyelftools/readelf fallback."""
    try:
        file_size = so_path.stat().st_size
        with so_path.open("rb") as handle:
            parsed = parse_elf_stream(handle, file_size)
        if parsed.needed or parsed.soname or parsed.abi:
            return parsed
    except OSError:
        return ElfInfo()

    if HAS_PYELFTOOLS:
        try:
            info = ElfInfo()
            with so_path.open("rb") as handle:
                elf = ELFFile(handle)
                info.is_64bit = elf.elfclass == 64
                for section in elf.iter_sections():
                    if isinstance(section, DynamicSection):
                        for tag in section.iter_tags():
                            if tag.entry.d_tag == "DT_NEEDED":
                                if tag.needed not in info.needed:
                                    info.needed.append(tag.needed)
                            elif tag.entry.d_tag == "DT_SONAME":
                                info.soname = tag.soname
            return info
        except Exception:
            pass

    if shutil.which("readelf"):
        proc = subprocess.run(
            ["readelf", "-d", str(so_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        info = ElfInfo()
        for line in proc.stdout.splitlines():
            if "(NEEDED)" in line and "[" in line:
                lib = line.split("[", 1)[1].split("]", 1)[0]
                if lib not in info.needed:
                    info.needed.append(lib)
            elif "(SONAME)" in line and "[" in line:
                info.soname = line.split("[", 1)[1].split("]", 1)[0]
        return info

    return ElfInfo()
