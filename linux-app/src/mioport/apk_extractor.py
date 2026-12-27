from __future__ import annotations

import hashlib
import json
import re
import tempfile
import zipfile
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .axml_parser import parse_apk_manifest
from .elf_reader import parse_elf_bytes, read_elf_info
from .file_synthesizer import CompanionFile
from .framework_analyzer import FRAMEWORK_PARTITIONS, is_core_framework_file
from .mio_sync import lookup_fs_config, normalize_partition_root, resolve_selinux_context
from .models import ApkEntry, DependencyItem, DependencyKind, MioProject
from .security import assert_safe_relative_path, atomic_write_bytes, atomic_write_text, safe_join, sha256_file

_MAX_EMBEDDED_SO_BYTES = 64 * 1024 * 1024  # 64 MiB cap per embedded .so
_MAX_DEX_SCAN_BYTES = 32 * 1024 * 1024      # 32 MiB cap per classes*.dex
_MAX_COMPANION_APKS = 16
_LIB_XML_RE = re.compile(r'<library\s+[^>]*name="([^"]+)"[^>]*file="([^"]+)"', re.IGNORECASE)
_GENERIC_SHARED_UIDS = {"android.uid.system", "android.uid.shell", "android.uid.phone", "android.uid.bluetooth", "android.uid.nfc"}
_IGNORED_COMPANION_PKGS = {
    "android",
    "com.android.settings",
    "com.android.systemui",
    "com.android.phone",
    "com.android.bluetooth",
    "com.android.nfc",
    "com.android.shell",
    "com.android.vending",
    "com.android.chrome",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.google.android.googlequicksearchbox",
    "com.miui.securitycenter",
    "com.miui.home",
}
_CAMERA_COMPANION_PACKAGES = {
    "com.miui.gallery",
    "com.miui.mediaeditor",
    "com.miui.extraphoto",
    "com.xiaomi.cameratools",
    "com.android.cameraextensions",
    "com.xiaomi.scanner",
}
_CAMERA_COMPANION_PREFIXES = ("com.xiaomi.camera.", "com.miui.camera.")
_MIUI_FRAMEWORK_APKS = (
    "miuisystem.apk",
    "framework-ext-res.apk",
    "miui.apk",
    "miuix.apk",
    "org.ifaa.android.manager.apk",
)
_MIUI_ADDITIVE_JAR_KEYWORDS = (
    "miui-framework",
    "miui-services",
    "miui-cameraopt",
    "camera_impl",
    "com.xiaomi.camera",
    "vendor.xiaomi.hardware.camera",
    "androidx.camera.extensions",
    "miuix",
)
_DEX_FW_SIGNATURES = (b"Lcom/xiaomi/", b"Lmiui/", b"Lmiuix/", b"Lorg/ifaa/")
_EXTRA_APP_EXTS = {".jar", ".xml", ".json", ".bin", ".conf", ".txt"}


@dataclass
class ProjectIndex:
    """Reusable per-project index so switching APKs in the GUI is instantaneous."""
    shared_libs: dict[tuple[bool, str], tuple[str, Path]] = field(default_factory=dict)
    java_libs: dict[str, tuple[str, Path]] = field(default_factory=dict)
    overlays_by_target: dict[str, list[tuple[str, Path]]] = field(default_factory=dict)
    apks_by_package: dict[str, ApkEntry] = field(default_factory=dict)
    apks_by_authority: dict[str, ApkEntry] = field(default_factory=dict)
    apks: list[ApkEntry] = field(default_factory=list)


@dataclass
class ExtractionReport:
    items: list[DependencyItem] = field(default_factory=list)
    unresolved_libs: list[str] = field(default_factory=list)
    sibling_apks: list[str] = field(default_factory=list)
    companion_apks: list[ApkEntry] = field(default_factory=list)
    core_warnings: list[str] = field(default_factory=list)
    dex_framework_refs: list[str] = field(default_factory=list)


def read_elf_needed_and_soname(so_path: Path) -> tuple[list[str], Optional[str]]:
    """Extract DT_NEEDED and DT_SONAME using fast seek-based ELF parser + fallbacks."""
    info = read_elf_info(so_path)
    return info.needed, info.soname


def scan_apks(
    project: MioProject,
    compute_sha: bool = False,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> list[ApkEntry]:
    """Discover every APK across all unpacked partitions quickly (SHA-256 optional/lazy)."""
    discovered: list[ApkEntry] = []
    seen_real: set[Path] = set()
    for partition in project.partitions:
        part_root = normalize_partition_root(project, partition)
        for app_type in ("priv-app", "app", "overlay", "framework"):
            base = part_root / app_type
            if not base.is_dir():
                continue
            for apk_path in sorted(base.rglob("*.apk")):
                if not apk_path.is_file() or apk_path.is_symlink():
                    continue
                resolved = apk_path.resolve()
                if resolved in seen_real:
                    continue
                seen_real.add(resolved)
                rel = f"{partition}/{apk_path.relative_to(part_root).as_posix()}"
                if progress_cb:
                    progress_cb(f"Indexation : {rel}")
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
                try:
                    size_bytes = apk_path.stat().st_size
                except OSError:
                    size_bytes = 0
                discovered.append(
                    ApkEntry(
                        name=apk_path.stem,
                        package_name=manifest.package_name or apk_path.parent.name,
                        partition=partition,
                        relative_path=rel,
                        app_type=app_type,
                        size_bytes=size_bytes,
                        sha256=sha256_file(apk_path) if compute_sha else "",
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
                        queries_packages=manifest.queries_packages,
                        provider_authorities=manifest.provider_authorities,
                    )
                )
    return discovered


def _index_shared_libs(project: MioProject) -> dict[tuple[bool, str], tuple[str, Path]]:
    """Map (is_64bit, library_filename) -> (partition, path) across partitions & unpacked APEX."""
    index: dict[tuple[bool, str], tuple[str, Path]] = {}
    for partition in project.partitions:
        part_root = normalize_partition_root(project, partition)
        for lib_dir, is_64 in (("lib64", True), ("lib", False)):
            folder = part_root / lib_dir
            if folder.is_dir():
                for so in sorted(folder.rglob("*.so")):
                    if so.is_file() and not so.is_symlink():
                        index.setdefault((is_64, so.name), (partition, so))
        # Also scan unpacked APEX directories (Android 12–16)
        apex_dir = part_root / "apex"
        if apex_dir.is_dir():
            for child in sorted(apex_dir.iterdir()):
                if not child.is_dir() or child.is_symlink():
                    continue
                for lib_dir, is_64 in (("lib64", True), ("lib", False)):
                    sub = child / lib_dir
                    if sub.is_dir():
                        for so in sorted(sub.rglob("*.so")):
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


def build_project_index(
    project: MioProject,
    apks: Optional[list[ApkEntry]] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> ProjectIndex:
    """Build reusable shared library, Java lib, and RRO overlay caches for a project."""
    if progress_cb:
        progress_cb("Indexation des bibliotheques natives (.so & APEX)...")
    shared_libs = _index_shared_libs(project)
    if progress_cb:
        progress_cb("Indexation des bibliotheques Java (<library>)...")
    java_libs = _index_declared_java_libs(project)

    apk_list = apks if apks is not None else scan_apks(project, compute_sha=False)
    overlays: dict[str, list[tuple[str, Path]]] = {}
    apks_by_pkg: dict[str, ApkEntry] = {}
    apks_by_auth: dict[str, ApkEntry] = {}
    for a in apk_list:
        if a.app_type == "overlay" and a.overlay_target_package:
            rel_inside = a.relative_path.split("/", 1)[1]
            ov_path = normalize_partition_root(project, a.partition) / rel_inside
            if ov_path.is_file():
                overlays.setdefault(a.overlay_target_package, []).append((a.partition, ov_path))
        elif a.app_type != "framework":
            if a.package_name and a.package_name not in apks_by_pkg:
                apks_by_pkg[a.package_name] = a
            for auth in a.provider_authorities:
                if auth not in apks_by_auth:
                    apks_by_auth[auth] = a

    return ProjectIndex(
        shared_libs=shared_libs,
        java_libs=java_libs,
        overlays_by_target=overlays,
        apks_by_package=apks_by_pkg,
        apks_by_authority=apks_by_auth,
        apks=apk_list,
    )


def _is_ignored_companion(pkg: str) -> bool:
    if not pkg or len(pkg) < 6 or pkg in _IGNORED_COMPANION_PKGS:
        return True
    return pkg.startswith(("com.android.providers.", "com.android.internal."))


def _discover_companion_apks(
    apk_path: Path,
    apk: ApkEntry,
    project_index: ProjectIndex,
    is_camera: bool,
) -> list[tuple[ApkEntry, str]]:
    """Find companion APKs referenced via <queries>, DEX strings, provider authorities, or Camera family."""
    found: dict[str, tuple[ApkEntry, str]] = {}

    def _add(entry: ApkEntry, reason: str) -> None:
        if entry.relative_path == apk.relative_path or entry.package_name == apk.package_name:
            return
        if _is_ignored_companion(entry.package_name):
            return
        if entry.package_name not in found and len(found) < _MAX_COMPANION_APKS:
            found[entry.package_name] = (entry, reason)

    # 1. Explicit <queries><package android:name="..."/></queries>
    for q_pkg in apk.queries_packages:
        candidate = project_index.apks_by_package.get(q_pkg)
        if candidate:
            _add(candidate, "queries")

    # 2. Known Camera/MIUI/HyperOS companion APKs when porting a Camera app
    if is_camera:
        for pkg_name, candidate in project_index.apks_by_package.items():
            if pkg_name in _CAMERA_COMPANION_PACKAGES or pkg_name.startswith(_CAMERA_COMPANION_PREFIXES):
                _add(candidate, "camera-helper")

    # 3. Fast byte scan of classes*.dex against indexed companion packages & provider authorities
    pkg_candidates = [
        (pkg_name.encode("utf-8"), entry)
        for pkg_name, entry in project_index.apks_by_package.items()
        if not _is_ignored_companion(pkg_name)
        and entry.package_name != apk.package_name
        and entry.package_name not in found
    ]
    auth_candidates = [
        (auth.encode("utf-8"), entry)
        for auth, entry in project_index.apks_by_authority.items()
        if len(auth) >= 8
        and not _is_ignored_companion(entry.package_name)
        and entry.package_name != apk.package_name
        and entry.package_name not in found
    ]
    if pkg_candidates or auth_candidates:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for member in zf.infolist():
                    if not (member.filename.startswith("classes") and member.filename.endswith(".dex")):
                        continue
                    if member.file_size > _MAX_DEX_SCAN_BYTES:
                        continue
                    blob = zf.read(member)
                    for needle, entry in pkg_candidates:
                        if entry.package_name not in found and needle in blob:
                            _add(entry, "dex-ref")
                    for needle, entry in auth_candidates:
                        if entry.package_name not in found and needle in blob:
                            _add(entry, "provider-ref")
        except (zipfile.BadZipFile, OSError):
            pass

    return list(found.values())


def resolve_dependency_report(
    project: MioProject,
    apk: ApkEntry,
    project_index: Optional[ProjectIndex] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
    extra_apks: Optional[list[ApkEntry]] = None,
) -> ExtractionReport:
    """Full atomic extraction report: APK, splits, companion APKs, ELF BFS, Java JARs, XMLs, configs, VINTF, SELinux, overlays, and unresolved DT_NEEDED."""
    part_root = normalize_partition_root(project, apk.partition)
    rel_inside = apk.relative_path.split("/", 1)[1]
    apk_path = part_root / rel_inside
    if not apk_path.is_file() or apk_path.is_symlink():
        return ExtractionReport()

    if project_index is None:
        project_index = build_project_index(project, progress_cb=progress_cb)

    items: dict[str, DependencyItem] = {}
    unresolved: set[str] = set()
    sibling_apks: list[str] = []
    resolved_companions: list[ApkEntry] = []
    core_warnings: list[str] = []
    dex_fw_refs: set[str] = set()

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
        try:
            size_b = path.stat().st_size
            digest = sha256_file(path)
        except OSError:
            size_b = 0
            digest = ""
        items[rel] = DependencyItem(
            kind=kind,
            partition=partition,
            relative_path=rel,
            size_bytes=size_b,
            sha256=digest,
            soname=soname,
            needed_by=[needed_by],
            selinux_context=resolve_selinux_context(rel, project.file_contexts),
            fs_config=lookup_fs_config(project.fs_config, rel),
            abi=abi,
            is_vendor=(partition in ("vendor", "odm", "vendor_dlkm", "odm_dlkm")),
        )
        return rel

    if progress_cb:
        progress_cb(f"Analyse de {apk.name} ({apk.package_name})...")

    apk_rel = register(DependencyKind.APK, apk.partition, apk_path, "root")
    if apk.app_type == "framework" and is_core_framework_file(apk_path.name):
        core_warnings.append(
            f"{apk_rel} est un APK framework OS coeur : NE JAMAIS ecraser sur la cible (risque de bootloop)."
        )
    lib_index = project_index.shared_libs
    queue: deque[tuple[Path, str, bool]] = deque()
    visited_libs: set[tuple[bool, str]] = set()
    apk_archives_to_inspect: list[tuple[Path, str]] = [(apk_path, apk_rel)]

    # 1a. Sibling/split APKs, adjacent extracted native libs, extra app files, and oat artifacts
    app_dir = apk_path.parent
    for sib in sorted(app_dir.glob("*.apk")):
        if sib == apk_path or not sib.is_file() or sib.is_symlink():
            continue
        sib_rel = register(DependencyKind.APK, apk.partition, sib, f"{apk_rel} (split/sibling)")
        sibling_apks.append(sib_rel)
        apk_archives_to_inspect.append((sib, sib_rel))

    for extra in sorted(app_dir.rglob("*")):
        if not extra.is_file() or extra.is_symlink():
            continue
        if extra.suffix == ".so":
            info = read_elf_info(extra)
            rel = register(DependencyKind.NATIVE_LIB, apk.partition, extra, apk_rel, soname=info.soname, abi=info.abi)
            queue.append((extra, rel, info.is_64bit))
        elif extra.suffix in (".odex", ".vdex", ".art"):
            register(DependencyKind.OAT_ARTIFACT, apk.partition, extra, apk_rel)
        elif extra.suffix.lower() in _EXTRA_APP_EXTS and extra != apk_path:
            register(DependencyKind.SHARED_RES, apk.partition, extra, f"{apk_rel} (ressource app)")

    # 1b. Inspect .so files stored INSIDE main APK and split APKs
    for archive_path, archive_rel in apk_archives_to_inspect:
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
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
                    info = parse_elf_bytes(zf.read(member))
                    effective_64 = info.is_64bit if info.abi else is_64
                    for lib_name in info.needed:
                        key = (effective_64, lib_name)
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
                                f"{archive_rel}::{member.filename}",
                                soname=lib_name,
                                abi=emb_abi,
                            )
                            queue.append((dep_path, dep_rel, effective_64))
                        else:
                            unresolved.add(lib_name)
        except (zipfile.BadZipFile, OSError):
            pass

    # 1c. Declared <uses-native-library> entries
    for nlib in apk.uses_native_libraries:
        matched_any = False
        for is_64 in (True, False):
            key = (is_64, nlib)
            if key in visited_libs:
                matched_any = True
                continue
            match = lib_index.get(key)
            if match:
                matched_any = True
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
        if not matched_any:
            unresolved.add(nlib)

    # 2. Recursive ABI-aware DT_NEEDED ELF resolution with cycle protection
    if progress_cb:
        progress_cb("Resolution recursive ELF DT_NEEDED...")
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
                # Only record non-NDK/non-bionic libs as unresolved for cleaner signal
                if lib_name not in {"libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libstdc++.so"}:
                    unresolved.add(lib_name)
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

    # 3. Java <uses-library> framework JARs (protect core OS JARs from auto-injection)
    for jlib in apk.uses_libraries:
        match = project_index.java_libs.get(jlib)
        if match:
            j_part, j_path = match
            if is_core_framework_file(j_path.name):
                core_warnings.append(
                    f"{j_part}/framework/{j_path.name} reference via uses-library : framework OS coeur protege (ne pas ecraser)."
                )
            else:
                register(DependencyKind.JAVA_LIB, j_part, j_path, f"{apk_rel} (uses-library)")
            continue
        for partition in project.partitions:
            jar_candidate = normalize_partition_root(project, partition) / "framework" / f"{jlib}.jar"
            if jar_candidate.is_file() and not jar_candidate.is_symlink():
                if is_core_framework_file(jar_candidate.name):
                    core_warnings.append(
                        f"{partition}/framework/{jar_candidate.name} reference via uses-library : framework OS coeur protege (ne pas ecraser)."
                    )
                else:
                    register(DependencyKind.JAVA_LIB, partition, jar_candidate, f"{apk_rel} (uses-library)")
                break

    # 4. Matching metadata, permissions, sysconfig, init, VINTF, SELinux, public.libraries, camera/device configs
    if progress_cb:
        progress_cb("Scan des XML, sysconfig, init.rc, VINTF et configs...")
    stem = apk.name.lower()
    pkg = apk.package_name.lower()
    collected_so_names = {Path(k).name for k, v in items.items() if v.kind == DependencyKind.NATIVE_LIB}
    match_tokens = [t for t in (pkg, stem) if len(t) >= 4]
    is_camera = any(k in f"{pkg} {stem}" for k in ("camera", "aperture", "optica"))

    for partition in project.partitions:
        p_root = normalize_partition_root(project, partition)
        for sub, kind in (
            ("etc/permissions", DependencyKind.PRIVAPP_XML),
            ("etc/sysconfig", DependencyKind.SYSCONFIG_XML),
            ("etc/default-permissions", DependencyKind.DEFAULT_PERM_XML),
            ("etc/init", DependencyKind.INIT_RC),
            ("etc/vintf/manifest", DependencyKind.VINTF_HAL),
            ("etc/selinux", DependencyKind.SEPOLICY),
            ("etc/device_features", DependencyKind.SHARED_RES),
            ("etc/camera", DependencyKind.SHARED_RES),
        ):
            folder = p_root / sub
            if not folder.is_dir():
                continue
            for cfg in sorted(folder.glob("*")):
                if not cfg.is_file() or cfg.is_symlink():
                    continue
                low = cfg.name.lower()
                name_hit = any(tok in low for tok in match_tokens) or (is_camera and "camera" in low)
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

        # Match etc/public.libraries*.txt entries that expose any extracted .so
        etc_dir = p_root / "etc"
        if etc_dir.is_dir() and collected_so_names:
            for pub_txt in sorted(etc_dir.glob("public.libraries*.txt")):
                if not pub_txt.is_file() or pub_txt.is_symlink() or pub_txt.stat().st_size > 256 * 1024:
                    continue
                text = pub_txt.read_text(encoding="utf-8", errors="replace")
                if any(so_name in text for so_name in collected_so_names):
                    register(DependencyKind.SHARED_RES, partition, pub_txt, f"{apk_rel} (public.libraries)")

    # 5. Matching RRO overlays (cached!) and custom sharedUserId sibling APKs
    if apk.package_name:
        for ov_part, ov_path in project_index.overlays_by_target.get(apk.package_name, []):
            if ov_path != apk_path:
                register(DependencyKind.OVERLAY_RRO, ov_part, ov_path, f"{apk_rel} (overlay)")

    companion_targets: list[tuple[ApkEntry, str]] = []
    seen_companion_rel: set[str] = {apk.relative_path}

    if apk.shared_user_id and apk.shared_user_id not in _GENERIC_SHARED_UIDS:
        for other in project_index.apks:
            if other.relative_path not in seen_companion_rel and other.shared_user_id == apk.shared_user_id:
                companion_targets.append((other, "sharedUserId"))
                seen_companion_rel.add(other.relative_path)

    # 6. Auto-discover APK-to-APK dependencies (<queries>, DEX refs, providers, Camera helpers)
    if progress_cb:
        progress_cb("Detection des APKs compagnons (<queries>, DEX, providers)...")
    for comp_apk, reason in _discover_companion_apks(apk_path, apk, project_index, is_camera):
        if comp_apk.relative_path not in seen_companion_rel:
            companion_targets.append((comp_apk, reason))
            seen_companion_rel.add(comp_apk.relative_path)

    # 7. Include any manually selected companion APKs from GUI/CLI
    for manual in extra_apks or []:
        if manual.relative_path not in seen_companion_rel:
            companion_targets.append((manual, "manuel"))
            seen_companion_rel.add(manual.relative_path)

    # Collect additive framework APKs/JARs referenced in DEX or belonging to MIUI/Xiaomi Camera layer
    is_miui_camera = is_camera and any(t in f"{pkg} {stem}" for t in ("miui", "xiaomi", "hyperos", "leica"))
    if progress_cb:
        progress_cb("Verification de la couche framework/*.apk et *.jar...")

    fw_candidates: list[tuple[str, Path, str]] = []
    for partition in project.partitions:
        if partition not in FRAMEWORK_PARTITIONS:
            continue
        fw_dir = normalize_partition_root(project, partition) / "framework"
        if not fw_dir.is_dir():
            continue
        for entry in sorted(fw_dir.iterdir()):
            if not entry.is_file() or entry.is_symlink():
                continue
            suf = entry.suffix.lower()
            if suf in (".apk", ".jar") and not is_core_framework_file(entry.name):
                fw_candidates.append((partition, entry, suf))

    # Fast byte scan of classes*.dex in main + split archives for MIUI/Xiaomi/framework stems
    dex_needles = [(entry.stem.encode("utf-8"), entry.stem.lower()) for _, entry, _ in fw_candidates if len(entry.stem) >= 5]
    has_miui_dex_sig = False
    for archive_path, _ in apk_archives_to_inspect:
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.infolist():
                    if not (member.filename.startswith("classes") and member.filename.endswith(".dex")):
                        continue
                    if member.file_size > _MAX_DEX_SCAN_BYTES:
                        continue
                    blob = zf.read(member)
                    if not has_miui_dex_sig and any(sig in blob for sig in _DEX_FW_SIGNATURES):
                        has_miui_dex_sig = True
                    for needle, stem_low in dex_needles:
                        if stem_low not in dex_fw_refs and needle in blob:
                            dex_fw_refs.add(stem_low)
        except (zipfile.BadZipFile, OSError):
            pass

    for fw_part, fw_path, suf in fw_candidates:
        low_name = fw_path.name.lower()
        stem_low = fw_path.stem.lower()
        in_dex = stem_low in dex_fw_refs
        is_miui_fw_apk = suf == ".apk" and low_name in _MIUI_FRAMEWORK_APKS and (is_miui_camera or has_miui_dex_sig)
        is_miui_fw_jar = suf == ".jar" and (
            is_miui_camera and any(kw in low_name for kw in _MIUI_ADDITIVE_JAR_KEYWORDS)
        )
        if in_dex or is_miui_fw_apk or is_miui_fw_jar:
            reason_tag = "dex-framework-ref" if in_dex else "miui-framework-additif"
            if suf == ".apk":
                fw_rel = register(DependencyKind.APK, fw_part, fw_path, f"{apk_rel} ({reason_tag})")
                sibling_apks.append(fw_rel)
            else:
                register(DependencyKind.JAVA_LIB, fw_part, fw_path, f"{apk_rel} ({reason_tag})")

    # Resolve each companion APK's own splits, native libs, DT_NEEDED, XMLs, and overlays
    comp_queue: deque[tuple[Path, str, bool]] = deque()
    for comp_apk, reason in companion_targets:
        comp_root = normalize_partition_root(project, comp_apk.partition)
        comp_inside = comp_apk.relative_path.split("/", 1)[1]
        comp_path = comp_root / comp_inside
        if not comp_path.is_file() or comp_path.is_symlink():
            continue
        comp_rel = register(DependencyKind.APK, comp_apk.partition, comp_path, f"{apk_rel} ({reason})")
        sibling_apks.append(comp_rel)
        resolved_companions.append(comp_apk)

        # Companion splits & adjacent libs
        comp_dir = comp_path.parent
        comp_archives = [(comp_path, comp_rel)]
        for c_sib in sorted(comp_dir.glob("*.apk")):
            if c_sib != comp_path and c_sib.is_file() and not c_sib.is_symlink():
                c_sib_rel = register(DependencyKind.APK, comp_apk.partition, c_sib, f"{comp_rel} (split)")
                sibling_apks.append(c_sib_rel)
                comp_archives.append((c_sib, c_sib_rel))
        for c_so in sorted(comp_dir.rglob("*.so")):
            if c_so.is_file() and not c_so.is_symlink():
                info = read_elf_info(c_so)
                so_rel = register(DependencyKind.NATIVE_LIB, comp_apk.partition, c_so, comp_rel, soname=info.soname, abi=info.abi)
                comp_queue.append((c_so, so_rel, info.is_64bit))

        # Companion embedded .so libs
        for c_arch, c_arch_rel in comp_archives:
            try:
                with zipfile.ZipFile(c_arch, "r") as zf:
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
                        info = parse_elf_bytes(zf.read(member))
                        eff_64 = info.is_64bit if info.abi else is_64
                        for lib_name in info.needed:
                            key = (eff_64, lib_name)
                            if key in visited_libs:
                                continue
                            visited_libs.add(key)
                            match = lib_index.get(key)
                            if match:
                                d_part, d_path = match
                                d_rel = register(
                                    DependencyKind.NATIVE_LIB,
                                    d_part,
                                    d_path,
                                    f"{c_arch_rel}::{member.filename}",
                                    soname=lib_name,
                                    abi=emb_abi,
                                )
                                comp_queue.append((d_path, d_rel, eff_64))
                            elif lib_name not in {"libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libstdc++.so"}:
                                unresolved.add(lib_name)
            except (zipfile.BadZipFile, OSError):
                pass

        # Companion overlays & permissions XML
        if comp_apk.package_name:
            for ov_part, ov_path in project_index.overlays_by_target.get(comp_apk.package_name, []):
                if ov_path != comp_path:
                    register(DependencyKind.OVERLAY_RRO, ov_part, ov_path, f"{comp_rel} (overlay)")
        comp_tokens = [t for t in (comp_apk.package_name.lower(), comp_apk.name.lower()) if len(t) >= 4]
        for partition in project.partitions:
            p_root = normalize_partition_root(project, partition)
            for sub, kind in (
                ("etc/permissions", DependencyKind.PRIVAPP_XML),
                ("etc/sysconfig", DependencyKind.SYSCONFIG_XML),
                ("etc/default-permissions", DependencyKind.DEFAULT_PERM_XML),
            ):
                folder = p_root / sub
                if not folder.is_dir():
                    continue
                for cfg in sorted(folder.glob("*.xml")):
                    if not cfg.is_file() or cfg.is_symlink():
                        continue
                    low = cfg.name.lower()
                    if any(tok in low for tok in comp_tokens) or (
                        cfg.stat().st_size <= 512 * 1024
                        and f'package="{comp_apk.package_name}"' in cfg.read_text(encoding="utf-8", errors="replace")
                    ):
                        register(kind, partition, cfg, comp_rel)

    # Trace DT_NEEDED for companion APKs' native libs
    while comp_queue:
        current_so, parent_rel, parent_is_64 = comp_queue.popleft()
        info = read_elf_info(current_so)
        eff_64 = info.is_64bit if info.abi else parent_is_64
        for lib_name in info.needed:
            key = (eff_64, lib_name)
            if key in visited_libs:
                continue
            visited_libs.add(key)
            match = lib_index.get(key)
            if not match:
                if lib_name not in {"libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libstdc++.so"}:
                    unresolved.add(lib_name)
                continue
            d_part, d_path = match
            d_rel = register(
                DependencyKind.NATIVE_LIB,
                d_part,
                d_path,
                parent_rel,
                soname=lib_name,
                abi="arm64-v8a" if eff_64 else "armeabi-v7a",
            )
            comp_queue.append((d_path, d_rel, eff_64))

    return ExtractionReport(
        items=list(items.values()),
        unresolved_libs=sorted(unresolved),
        sibling_apks=sorted(set(sibling_apks)),
        companion_apks=resolved_companions,
        core_warnings=sorted(set(core_warnings)),
        dex_framework_refs=sorted(dex_fw_refs),
    )


def resolve_dependency_closure(
    project: MioProject,
    apk: ApkEntry,
    project_index: Optional[ProjectIndex] = None,
) -> list[DependencyItem]:
    """Backward-compatible wrapper returning the list of resolved DependencyItems."""
    return resolve_dependency_report(project, apk, project_index=project_index).items


def extract_raw_bundle(
    source: MioProject,
    dependencies: list[DependencyItem],
    out_dir: Path,
    companion_files: list[CompanionFile] | None = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> dict:
    """Extract all resolved APKs, libs, XMLs, configs, overlays & companions cleanly into a directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[dict] = []
    sha_lines: list[str] = []

    for dep in dependencies:
        clean_rel = assert_safe_relative_path(dep.relative_path)
        part, rel_inside = clean_rel.split("/", 1)
        src_path = safe_join(normalize_partition_root(source, part), rel_inside)
        if not src_path.is_file() or src_path.is_symlink():
            continue
        if progress_cb:
            progress_cb(f"Extraction : {clean_rel}")
        dest = safe_join(out_dir, clean_rel)
        data = src_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        atomic_write_bytes(dest, data, mode=0o644)
        sha_lines.append(f"{digest}  {clean_rel}")
        extracted.append(
            {
                "path": clean_rel,
                "kind": dep.kind.value,
                "size_bytes": len(data),
                "sha256": digest,
                "selinux": dep.selinux_context or "u:object_r:system_file:s0",
                "needed_by": dep.needed_by,
            }
        )

    for cf in companion_files or []:
        clean_rel = assert_safe_relative_path(cf.relative_path)
        dest = safe_join(out_dir, clean_rel)
        payload = cf.content.encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        atomic_write_bytes(dest, payload, mode=0o644)
        sha_lines.append(f"{digest}  {clean_rel}")
        extracted.append(
            {
                "path": clean_rel,
                "kind": "companion_synthesized",
                "size_bytes": len(payload),
                "sha256": digest,
                "selinux": cf.selinux_context,
                "needed_by": ["synthesized"],
            }
        )

    manifest = {
        "source_project": source.name,
        "offline": True,
        "total_files": len(extracted),
        "files": extracted,
    }
    atomic_write_text(out_dir / "manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
    atomic_write_text(out_dir / "SHA256SUMS", "\n".join(sha_lines) + "\n")
    return manifest
