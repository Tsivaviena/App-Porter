from __future__ import annotations

import re
import tempfile
import zipfile
from collections import deque
from pathlib import Path
from typing import Optional

from .axml_parser import parse_apk_manifest
from .elf_reader import read_elf_info
from .mio_sync import lookup_fs_config, normalize_partition_root, resolve_selinux_context
from .models import ApkEntry, DependencyItem, DependencyKind, MioProject
from .security import sha256_file

_MAX_EMBEDDED_SO_BYTES = 64 * 1024 * 1024  # 64 MiB cap per embedded .so
_LIB_XML_RE = re.compile(r'<library\s+[^>]*name="([^"]+)"[^>]*file="([^"]+)"', re.IGNORECASE)


def read_elf_needed_and_soname(so_path: Path) -> tuple[list[str], Optional[str]]:
    """Extract DT_NEEDED and DT_SONAME using pure-Python ELF parser + fallbacks."""
    info = read_elf_info(so_path)
    return info.needed, info.soname


def scan_apks(project: MioProject) -> list[ApkEntry]:
    """Discover every APK across all unpacked partitions and parse real AndroidManifest metadata."""
    discovered: list[ApkEntry] = []
    for partition in project.partitions:
        part_root = normalize_partition_root(project, partition)
        for app_type in ("priv-app", "app", "overlay"):
            base = part_root / app_type
            if not base.is_dir():
                continue
            for apk_path in sorted(base.rglob("*.apk")):
                if not apk_path.is_file() or apk_path.is_symlink():
                    continue
                rel = f"{partition}/{apk_path.relative_to(part_root).as_posix()}"
                abis: list[str] = []
                try:
                    with zipfile.ZipFile(apk_path, "r") as zf:
                        for name in zf.namelist():
                            if name.startswith("lib/") and name.endswith(".so"):
                                parts = name.split("/")
                                if len(parts) >= 3 and parts[1] not in abis:
                                    abis.append(parts[1])
                except (zipfile.BadZipFile, OSError):
                    pass

                manifest = parse_apk_manifest(apk_path)
                oat_dir = apk_path.parent / "oat"
                discovered.append(
                    ApkEntry(
                        name=apk_path.stem,
                        package_name=manifest.package_name or apk_path.parent.name,
                        partition=partition,
                        relative_path=rel,
                        app_type=app_type,
                        size_bytes=apk_path.stat().st_size,
                        sha256=sha256_file(apk_path),
                        version_name=manifest.version_name,
                        version_code=manifest.version_code,
                        min_sdk=manifest.min_sdk,
                        target_sdk=manifest.target_sdk,
                        abis=sorted(abis),
                        uses_permissions=manifest.uses_permissions,
                        uses_libraries=manifest.uses_libraries,
                        uses_native_libraries=manifest.uses_native_libraries,
                        has_oat=oat_dir.is_dir(),
                        shared_user_id=manifest.shared_user_id,
                        overlay_target_package=manifest.overlay_target_package,
                    )
                )
    return discovered


def _index_shared_libs(project: MioProject) -> dict[tuple[bool, str], tuple[str, Path]]:
    """Map (is_64bit, library_filename) -> (partition, path) across all partitions."""
    index: dict[tuple[bool, str], tuple[str, Path]] = {}
    for partition in project.partitions:
        part_root = normalize_partition_root(project, partition)
        for lib_dir, is_64 in (("lib64", True), ("lib", False)):
            folder = part_root / lib_dir
            if not folder.is_dir():
                continue
            for so in sorted(folder.rglob("*.so")):
                if so.is_file() and not so.is_symlink():
                    index.setdefault((is_64, so.name), (partition, so))
    return index


def _index_declared_java_libs(project: MioProject) -> dict[str, tuple[str, Path]]:
    """Map <library name="..." file="..."/> declarations to existing JAR paths."""
    mapping: dict[str, tuple[str, Path]] = {}
    for partition in project.partitions:
        part_root = normalize_partition_root(project, partition)
        perm_dir = part_root / "etc" / "permissions"
        if not perm_dir.is_dir():
            continue
        for xml in sorted(perm_dir.glob("*.xml")):
            if not xml.is_file() or xml.is_symlink():
                continue
            text = xml.read_text(encoding="utf-8", errors="replace")
            for lib_name, lib_file in _LIB_XML_RE.findall(text):
                clean = lib_file.lstrip("/")
                if "/" not in clean:
                    continue
                jar_part, jar_rel = clean.split("/", 1)
                if jar_part in project.partitions:
                    candidate = normalize_partition_root(project, jar_part) / jar_rel
                    if candidate.is_file() and not candidate.is_symlink():
                        mapping.setdefault(lib_name, (jar_part, candidate))
    return mapping


def resolve_dependency_closure(
    project: MioProject, apk: ApkEntry
) -> list[DependencyItem]:
    """Recursively collect APK, embedded/adjacent ELF libs (ABI-aware BFS), Java JARs, XMLs, overlays, init, VINTF, sepolicy, and oat."""
    part_root = normalize_partition_root(project, apk.partition)
    rel_inside = apk.relative_path.split("/", 1)[1]
    apk_path = part_root / rel_inside
    if not apk_path.is_file() or apk_path.is_symlink():
        return []

    items: dict[str, DependencyItem] = {}

    def register(
        kind: DependencyKind,
        partition: str,
        path: Path,
        needed_by: str,
        soname: Optional[str] = None,
        abi: Optional[str] = None,
    ) -> str:
        p_root = normalize_partition_root(project, partition)
        rel = f"{partition}/{path.relative_to(p_root).as_posix()}"
        if rel in items:
            if needed_by not in items[rel].needed_by:
                items[rel].needed_by.append(needed_by)
            return rel
        items[rel] = DependencyItem(
            kind=kind,
            partition=partition,
            relative_path=rel,
            size_bytes=path.stat().st_size,
            sha256=sha256_file(path),
            soname=soname,
            needed_by=[needed_by],
            selinux_context=resolve_selinux_context(rel, project.file_contexts),
            fs_config=lookup_fs_config(project.fs_config, rel),
            abi=abi,
            is_vendor=(partition in ("vendor", "odm", "vendor_dlkm", "odm_dlkm")),
        )
        return rel

    apk_rel = register(DependencyKind.APK, apk.partition, apk_path, "root")

    lib_index = _index_shared_libs(project)
    queue: deque[tuple[Path, str, bool]] = deque()
    visited_libs: set[tuple[bool, str]] = set()

    # 1a. Adjacent extracted native libs & oat artifacts
    app_dir = apk_path.parent
    for so in sorted(app_dir.rglob("*.so")):
        if so.is_file() and not so.is_symlink():
            info = read_elf_info(so)
            rel = register(DependencyKind.NATIVE_LIB, apk.partition, so, apk_rel, soname=info.soname, abi=info.abi)
            queue.append((so, rel, info.is_64bit))

    for oat in sorted(app_dir.rglob("*")):
        if oat.is_file() and not oat.is_symlink() and oat.suffix in (".odex", ".vdex", ".art"):
            register(DependencyKind.OAT_ARTIFACT, apk.partition, oat, apk_rel)

    # 1b. Inspect .so files stored INSIDE the APK archive for external DT_NEEDED dependencies
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            with tempfile.TemporaryDirectory(prefix="mioport-so-") as tmp_dir:
                for member in zf.infolist():
                    if not (member.filename.startswith("lib/") and member.filename.endswith(".so")):
                        continue
                    if member.file_size > _MAX_EMBEDDED_SO_BYTES:
                        continue
                    parts = member.filename.split("/")
                    if len(parts) < 3:
                        continue
                    emb_abi = parts[1]
                    is_64 = "64" in emb_abi
                    tmp_so = Path(tmp_dir) / Path(member.filename).name
                    tmp_so.write_bytes(zf.read(member))
                    info = read_elf_info(tmp_so)
                    for lib_name in info.needed:
                        key = (info.is_64bit if info.abi else is_64, lib_name)
                        if key in visited_libs:
                            continue
                        visited_libs.add(key)
                        match = lib_index.get(key)
                        if match:
                            dep_part, dep_path = match
                            dep_rel = register(
                                DependencyKind.NATIVE_LIB,
                                dep_part,
                                dep_path,
                                f"{apk_rel}::{member.filename}",
                                soname=lib_name,
                                abi=emb_abi,
                            )
                            queue.append((dep_path, dep_rel, key[0]))
    except (zipfile.BadZipFile, OSError):
        pass

    # 1c. Declared <uses-native-library> entries
    for nlib in apk.uses_native_libraries:
        for is_64 in (True, False):
            key = (is_64, nlib)
            if key in visited_libs:
                continue
            match = lib_index.get(key)
            if match:
                visited_libs.add(key)
                dep_part, dep_path = match
                dep_rel = register(
                    DependencyKind.NATIVE_LIB,
                    dep_part,
                    dep_path,
                    f"{apk_rel} (uses-native-library)",
                    soname=nlib,
                    abi="arm64-v8a" if is_64 else "armeabi-v7a",
                )
                queue.append((dep_path, dep_rel, is_64))

    # 2. Recursive ABI-aware DT_NEEDED ELF resolution with cycle protection
    while queue:
        current_so, parent_rel, parent_is_64 = queue.popleft()
        info = read_elf_info(current_so)
        if parent_rel in items:
            if info.soname:
                items[parent_rel].soname = info.soname
            if info.abi and not items[parent_rel].abi:
                items[parent_rel].abi = info.abi
        effective_64 = info.is_64bit if info.abi else parent_is_64
        for lib_name in info.needed:
            key = (effective_64, lib_name)
            if key in visited_libs:
                continue
            visited_libs.add(key)
            match = lib_index.get(key)
            if not match:
                continue
            dep_part, dep_path = match
            dep_rel = register(
                DependencyKind.NATIVE_LIB,
                dep_part,
                dep_path,
                parent_rel,
                soname=lib_name,
                abi="arm64-v8a" if effective_64 else "armeabi-v7a",
            )
            queue.append((dep_path, dep_rel, effective_64))

    # 3. Java <uses-library> framework JARs
    java_index = _index_declared_java_libs(project)
    for jlib in apk.uses_libraries:
        match = java_index.get(jlib)
        if match:
            j_part, j_path = match
            register(DependencyKind.JAVA_LIB, j_part, j_path, f"{apk_rel} (uses-library)")
            continue
        for partition in project.partitions:
            jar_candidate = normalize_partition_root(project, partition) / "framework" / f"{jlib}.jar"
            if jar_candidate.is_file() and not jar_candidate.is_symlink():
                register(DependencyKind.JAVA_LIB, partition, jar_candidate, f"{apk_rel} (uses-library)")
                break

    # 4. Matching privapp-permissions, sysconfig, default-permissions, init.rc, VINTF, and sepolicy
    stem = apk.name.lower()
    pkg = apk.package_name.lower()
    match_tokens = [t for t in (pkg, stem) if len(t) >= 4]
    for partition in project.partitions:
        p_root = normalize_partition_root(project, partition)
        for sub, kind in (
            ("etc/permissions", DependencyKind.PRIVAPP_XML),
            ("etc/sysconfig", DependencyKind.SYSCONFIG_XML),
            ("etc/default-permissions", DependencyKind.DEFAULT_PERM_XML),
            ("etc/init", DependencyKind.INIT_RC),
            ("etc/vintf/manifest", DependencyKind.VINTF_HAL),
            ("etc/selinux", DependencyKind.SEPOLICY),
        ):
            folder = p_root / sub
            if not folder.is_dir():
                continue
            for cfg in sorted(folder.glob("*")):
                if not cfg.is_file() or cfg.is_symlink():
                    continue
                low = cfg.name.lower()
                name_hit = any(tok in low for tok in match_tokens)
                content_hit = False
                if not name_hit and kind in (
                    DependencyKind.PRIVAPP_XML,
                    DependencyKind.SYSCONFIG_XML,
                    DependencyKind.DEFAULT_PERM_XML,
                ) and cfg.suffix == ".xml" and cfg.stat().st_size <= 512 * 1024:
                    content = cfg.read_text(encoding="utf-8", errors="replace")
                    if f'package="{apk.package_name}"' in content:
                        content_hit = True
                if name_hit or content_hit:
                    register(kind, partition, cfg, apk_rel)

    # 5. Matching RRO overlays targeting this APK's real package name
    if apk.package_name:
        for partition in project.partitions:
            ov_root = normalize_partition_root(project, partition) / "overlay"
            if not ov_root.is_dir():
                continue
            for ov_apk in sorted(ov_root.rglob("*.apk")):
                if not ov_apk.is_file() or ov_apk.is_symlink() or ov_apk == apk_path:
                    continue
                ov_manifest = parse_apk_manifest(ov_apk)
                if ov_manifest.overlay_target_package == apk.package_name:
                    register(DependencyKind.OVERLAY_RRO, partition, ov_apk, f"{apk_rel} (overlay)")

    return list(items.values())
