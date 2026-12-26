from __future__ import annotations

import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    HAS_PYELFTOOLS = True
except ImportError:
    HAS_PYELFTOOLS = False

_ELF_MAGIC = b"\x7fELF"
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_SONAME = 14
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6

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


def parse_elf_bytes(data: bytes) -> ElfInfo:
    """Zero-dependency ELF DT_NEEDED, DT_SONAME, and ABI parser (32-bit & 64-bit)."""
    info = ElfInfo()
    if len(data) < 52 or data[:4] != _ELF_MAGIC:
        return info

    ei_class = data[4]  # 1 = ELF32, 2 = ELF64
    ei_data = data[5]   # 1 = LE, 2 = BE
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
    # (sh_type, sh_offset, sh_size, sh_link)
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

    for sh_type, sh_offset, sh_size, sh_link in sections:
        if sh_type != _SHT_DYNAMIC:
            continue
        if sh_link >= len(sections):
            continue
        str_type, str_off, str_size, _ = sections[sh_link]
        if str_type != _SHT_STRTAB or str_off + str_size > len(data):
            continue
        if sh_offset + sh_size > len(data):
            continue
        strtab = data[str_off : str_off + str_size]
        entry_fmt = endian + ("qQ" if is_64 else "iI")
        entry_size = struct.calcsize(entry_fmt)
        for off in range(sh_offset, sh_offset + sh_size - entry_size + 1, entry_size):
            d_tag, d_val = struct.unpack_from(entry_fmt, data, off)
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_NEEDED:
                name = _read_c_string(strtab, d_val)
                if name and name not in info.needed:
                    info.needed.append(name)
            elif d_tag == _DT_SONAME:
                name = _read_c_string(strtab, d_val)
                if name:
                    info.soname = name
        break

    return info


def read_elf_info(so_path: Path) -> ElfInfo:
    """Read ELF metadata using pure-Python parser, pyelftools, or readelf fallback."""
    try:
        data = so_path.read_bytes()
        parsed = parse_elf_bytes(data)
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
