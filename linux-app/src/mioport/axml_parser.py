from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import zipfile

# Android Binary XML chunk types
_RES_XML_TYPE = 0x0003
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_RESOURCE_MAP_TYPE = 0x0180
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_XML_END_ELEMENT_TYPE = 0x0103

_UTF8_FLAG = 1 << 8
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12
_NO_INDEX = 0xFFFFFFFF
_MAX_AXML_BYTES = 16 * 1024 * 1024  # 16 MiB safety cap against zip bombs


@dataclass
class ParsedManifest:
    package_name: str = ""
    version_name: str = ""
    version_code: int = 0
    min_sdk: int = 0
    target_sdk: int = 0
    shared_user_id: Optional[str] = None
    uses_permissions: list[str] = field(default_factory=list)
    uses_libraries: list[str] = field(default_factory=list)
    uses_native_libraries: list[str] = field(default_factory=list)
    overlay_target_package: Optional[str] = None
    queries_packages: list[str] = field(default_factory=list)
    provider_authorities: list[str] = field(default_factory=list)


def _decode_length8(data: bytes, offset: int) -> tuple[int, int]:
    val = data[offset]
    offset += 1
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset]
        offset += 1
    return val, offset


def _decode_length16(data: bytes, offset: int) -> tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if val & 0x8000:
        low = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        val = ((val & 0x7FFF) << 16) | low
    return val, offset


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or chunk_start + chunk_size > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8
    )
    if string_count > 200_000:
        return []
    is_utf8 = bool(flags & _UTF8_FLAG)
    offsets_pos = chunk_start + 28
    pool_base = chunk_start + strings_start
    chunk_end = chunk_start + chunk_size

    strings: list[str] = []
    for i in range(string_count):
        off_pos = offsets_pos + i * 4
        if off_pos + 4 > chunk_end:
            strings.append("")
            continue
        rel_off = struct.unpack_from("<I", data, off_pos)[0]
        pos = pool_base + rel_off
        if pos >= chunk_end:
            strings.append("")
            continue
        try:
            if is_utf8:
                _utf16_len, pos = _decode_length8(data, pos)
                byte_len, pos = _decode_length8(data, pos)
                if pos + byte_len > chunk_end:
                    strings.append("")
                else:
                    strings.append(data[pos : pos + byte_len].decode("utf-8", errors="replace"))
            else:
                char_len, pos = _decode_length16(data, pos)
                byte_len = char_len * 2
                if pos + byte_len > chunk_end:
                    strings.append("")
                else:
                    strings.append(data[pos : pos + byte_len].decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings


def _get_str(strings: list[str], idx: int) -> str:
    if idx == _NO_INDEX or idx < 0 or idx >= len(strings):
        return ""
    return strings[idx]


def parse_axml_manifest(data: bytes) -> ParsedManifest:
    """Pure-Python offline parser for Android binary AndroidManifest.xml."""
    result = ParsedManifest()
    if len(data) < 8 or len(data) > _MAX_AXML_BYTES:
        return result

    file_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != _RES_XML_TYPE or header_size < 8:
        return result

    limit = min(len(data), file_size if file_size >= header_size else len(data))
    offset = header_size
    strings: list[str] = []
    element_stack: list[str] = []

    while offset + 8 <= limit:
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > limit:
            break

        if chunk_type == _RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, offset, chunk_size)
        elif chunk_type == _RES_XML_START_ELEMENT_TYPE and chunk_size >= 36:
            elem_base = offset + chunk_header_size
            if elem_base + 20 > offset + chunk_size:
                break
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", data, elem_base
            )
            tag = _get_str(strings, name_idx)
            attrs: dict[str, tuple[str, int, int]] = {}
            attrs_base = elem_base + attr_start
            if attr_size < 20:
                attr_size = 20

            for i in range(attr_count):
                a_pos = attrs_base + i * attr_size
                if a_pos + 20 > offset + chunk_size:
                    break
                _a_ns, a_name, a_raw_val, _v_size, _v_res0, v_type, v_data = struct.unpack_from(
                    "<IIIHBBI", data, a_pos
                )
                attr_name = _get_str(strings, a_name)
                if not attr_name:
                    continue
                if v_type == _TYPE_STRING:
                    s_val = _get_str(strings, v_data) or _get_str(strings, a_raw_val)
                elif a_raw_val != _NO_INDEX:
                    s_val = _get_str(strings, a_raw_val)
                else:
                    s_val = ""
                attrs[attr_name] = (s_val, v_type, v_data)

            def str_attr(key: str) -> str:
                entry = attrs.get(key)
                return entry[0] if entry else ""

            def int_attr(key: str) -> int:
                entry = attrs.get(key)
                if not entry:
                    return 0
                s_val, v_type, v_data = entry
                if v_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
                    return struct.unpack("<i", struct.pack("<I", v_data))[0]
                if s_val.isdigit():
                    return int(s_val)
                return 0

            if tag == "manifest":
                pkg = str_attr("package")
                if pkg:
                    result.package_name = pkg
                ver_name = str_attr("versionName")
                if ver_name:
                    result.version_name = ver_name
                ver_code = int_attr("versionCode")
                if ver_code:
                    result.version_code = ver_code
                shared_uid = str_attr("sharedUserId")
                if shared_uid:
                    result.shared_user_id = shared_uid
            elif tag == "uses-sdk":
                min_s = int_attr("minSdkVersion")
                tgt_s = int_attr("targetSdkVersion")
                if min_s:
                    result.min_sdk = min_s
                if tgt_s:
                    result.target_sdk = tgt_s
            elif tag == "uses-permission":
                perm = str_attr("name")
                if perm and perm not in result.uses_permissions:
                    result.uses_permissions.append(perm)
            elif tag == "uses-library":
                lib = str_attr("name")
                if lib and lib not in result.uses_libraries:
                    result.uses_libraries.append(lib)
            elif tag == "uses-native-library":
                nlib = str_attr("name")
                if nlib and nlib not in result.uses_native_libraries:
                    result.uses_native_libraries.append(nlib)
            elif tag == "overlay":
                tgt_pkg = str_attr("targetPackage")
                if tgt_pkg:
                    result.overlay_target_package = tgt_pkg
            elif tag == "package" and "queries" in element_stack:
                q_pkg = str_attr("name")
                if q_pkg and q_pkg not in result.queries_packages:
                    result.queries_packages.append(q_pkg)
            elif tag == "provider":
                raw_auth = str_attr("authorities")
                if raw_auth:
                    for auth in raw_auth.split(";"):
                        clean_auth = auth.strip()
                        if clean_auth and clean_auth not in result.provider_authorities:
                            result.provider_authorities.append(clean_auth)
            element_stack.append(tag)
        elif chunk_type == _RES_XML_END_ELEMENT_TYPE:
            if element_stack:
                element_stack.pop()
        elif chunk_type == _RES_XML_RESOURCE_MAP_TYPE:
            pass

        offset += chunk_size

    return result


def parse_apk_manifest(apk_path: Path) -> ParsedManifest:
    """Safely read and parse AndroidManifest.xml from an APK archive."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            info = zf.getinfo("AndroidManifest.xml")
            if info.file_size > _MAX_AXML_BYTES:
                return ParsedManifest()
            raw = zf.read(info)
        return parse_axml_manifest(raw)
    except (KeyError, zipfile.BadZipFile, OSError, ValueError):
        return ParsedManifest()
