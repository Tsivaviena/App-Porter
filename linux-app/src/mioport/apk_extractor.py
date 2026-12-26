from __future__ import annotations

import shutil
import subprocess
import zipfile
from collections import deque
from pathlib import Path
from typing import Optional

from .mio_sync import normalize_partition_root, resolve_selinux_context
from .models import ApkEntry, DependencyItem, DependencyKind, MioProject
from .security import sha256_file

try:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    HAS_PYELFTOOLS = True
except ImportError:
    HAS_PYELFTOOLS = False


def read_elf_needed_and_soname(so_path: Path) -> tuple[list[str], Optional[str]]:
    """Extract DT_NEEDED and DT_SONAME using pyelftools with readelf fallback."""
    needed: list[str] = []
    soname: Optional[str] = None

    if HAS_PYELFTOOLS:
        try:
            with so_path.open("rb") as handle:
                elf = ELFFile(handle)
                for section in elf.iter_sections():
                    if isinstance(section, DynamicSection):
                        for tag in section.iter_tags():
                            if tag.entry.d_tag == "DT_NEEDED":
                                needed.append(tag.needed)
                            elif tag.entry.d_tag == "DT_SONAME":
                                soname = tag.soname
            return needed, soname
        except Exception:
            pass

    if shutil.which("readelf"):
        proc = subprocess.run(
            ["readelf", "-d", str(so_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in proc.stdout.splitlines():
            if "(NEEDED)" in line and "[" in line:
                needed.append(line.split("[", 1)[1].split("]", 1)[0])
            elif "(SONAME)" in line and "[" in line:
                soname = line.split("[", 1)[1].split("]", 1)[0]
    return needed, soname


def scan_apks(project: MioProject) -> list[ApkEntry]:
    """Discover every APK across all unpacked partitions in a MIO Kitchen project."""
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
                                abi = name.split("/")[1]
                                if abi not in abis:
                                    abis.append(abi)
                except zipfile.BadZipFile:
                    pass

                oat_dir = apk_path.parent / "oat"
                discovered.append(
                    ApkEntry(
                        name=apk_path.stem,
                        package_name=apk_path.parent.name,
                        partition=partition,
                        relative_path=rel,
                        app_type=app_type,
                        size_bytes=apk_path.stat().st_size,
                        sha256=sha256_file(apk_path),
                        abis=sorted(abis),
                        has_oat=oat_dir.is_dir(),
                    )
                )
    return discovered


def _index_shared_libs(project: MioProject) -> dict[str, tuple[str, Path]]:
    """Map library filename -> (partition, path) across all partitions."""
    index: dict[str, tuple[str, Path]] = {}
    for partition in project.partitions:
        part_root = normalize_partition_root(project, partition)
        for lib_dir in ("lib64", "lib"):
            folder = part_root / lib_dir
            if not folder.is_dir():
                continue
            for so in folder.rglob("*.so"):
                if so.is_file() and not so.is_symlink():
                    index.setdefault(so.name, (partition, so))
    return index


def resolve_dependency_closure(
    project: MioProject, apk: ApkEntry
) -> list[DependencyItem]:
    """Recursively collect APK, native ELF libs (BFS), metadata XML, overlays, and oat."""
    part_root = normalize_partition_root(project, apk.partition)
    rel_inside = apk.relative_path.split("/", 1)[1]
    apk_path = part_root / rel_inside
    if not apk_path.is_file():
        return []

    items: dict[str, DependencyItem] = {}

    def register(kind: DependencyKind, partition: str, path: Path, needed_by: str, soname: Optional[str] = None) -> str:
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
            fs_config=project.fs_config.get(rel),
            is_vendor=(partition in ("vendor", "odm")),
        )
        return rel

    apk_rel = register(DependencyKind.APK, apk.partition, apk_path, "root")

    # 1. Adjacent native libs & oat artifacts
    app_dir = apk_path.parent
    lib_index = _index_shared_libs(project)
    queue: deque[tuple[Path, str]] = deque()
    visited_libs: set[str] = set()

    for so in sorted(app_dir.rglob("*.so")):
        if so.is_file() and not so.is_symlink():
            rel = register(DependencyKind.NATIVE_LIB, apk.partition, so, apk_rel)
            queue.append((so, rel))

    for oat in sorted(app_dir.rglob("*")):
        if oat.is_file() and oat.suffix in (".odex", ".vdex", ".art"):
            register(DependencyKind.OAT_ARTIFACT, apk.partition, oat, apk_rel)

    # 2. Recursive DT_NEEDED ELF resolution with cycle protection
    while queue:
        current_so, parent_rel = queue.popleft()
        needed, soname = read_elf_needed_and_soname(current_so)
        if parent_rel in items and soname:
            items[parent_rel].soname = soname
        for lib_name in needed:
            if lib_name in visited_libs:
                continue
            visited_libs.add(lib_name)
            match = lib_index.get(lib_name)
            if not match:
                continue
            dep_part, dep_path = match
            dep_rel = register(DependencyKind.NATIVE_LIB, dep_part, dep_path, parent_rel, soname=lib_name)
            queue.append((dep_path, dep_rel))

    # 3. Matching privapp-permissions, sysconfig, and default-permissions XMLs
    stem = apk.name.lower()
    pkg = apk.package_name.lower()
    for partition in project.partitions:
        p_root = normalize_partition_root(project, partition)
        for sub, kind in (
            ("etc/permissions", DependencyKind.PRIVAPP_XML),
            ("etc/sysconfig", DependencyKind.SYSCONFIG_XML),
            ("etc/default-permissions", DependencyKind.DEFAULT_PERM_XML),
            ("etc/init", DependencyKind.INIT_RC),
        ):
            folder = p_root / sub
            if not folder.is_dir():
                continue
            for cfg in sorted(folder.glob("*")):
                if not cfg.is_file() or cfg.is_symlink():
                    continue
                low = cfg.name.lower()
                if stem in low or pkg in low:
                    register(kind, partition, cfg, apk_rel)

    return list(items.values())
