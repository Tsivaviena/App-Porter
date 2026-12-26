from __future__ import annotations

import re
from pathlib import Path

from .mio_sync import normalize_partition_root
from .models import MioProject


def parse_build_prop(text: str) -> dict[str, str]:
    """Parse Android build.prop key=value pairs safely, ignoring comments."""
    props: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            props[key] = value.strip()
    return props


def collect_project_props(project: MioProject) -> dict[str, str]:
    merged: dict[str, str] = {}
    candidates = [
        ("system", "build.prop"),
        ("system_ext", "etc/build.prop"),
        ("product", "etc/build.prop"),
        ("vendor", "build.prop"),
        ("odm", "etc/build.prop"),
    ]
    for part, rel in candidates:
        if part not in project.partitions:
            continue
        prop_file = normalize_partition_root(project, part) / rel
        if prop_file.is_file() and not prop_file.is_symlink():
            merged.update(parse_build_prop(prop_file.read_text(encoding="utf-8", errors="replace")))
    return merged


def collect_framework_jars(project: MioProject) -> list[str]:
    jars: list[str] = []
    for part in ("system", "system_ext", "product", "mi_ext", "my_product"):
        if part not in project.partitions:
            continue
        fw_dir = normalize_partition_root(project, part) / "framework"
        if fw_dir.is_dir():
            for jar in sorted(fw_dir.glob("*.jar")):
                if jar.is_file() and not jar.is_symlink():
                    jars.append(f"{part}/framework/{jar.name}")
    return jars


def collect_public_libraries(project: MioProject) -> list[str]:
    libs: list[str] = []
    for part in ("system", "system_ext", "product", "vendor"):
        if part not in project.partitions:
            continue
        etc_dir = normalize_partition_root(project, part) / "etc"
        if not etc_dir.is_dir():
            continue
        for txt in sorted(etc_dir.glob("public.libraries*.txt")):
            if not txt.is_file() or txt.is_symlink():
                continue
            for raw in txt.read_text(encoding="utf-8", errors="replace").splitlines():
                entry = raw.strip().split()[0] if raw.strip() and not raw.strip().startswith("#") else ""
                if entry and entry not in libs:
                    libs.append(entry)
    return libs


def collect_apex_names(project: MioProject) -> list[str]:
    names: list[str] = []
    for part in ("system", "system_ext", "product", "vendor"):
        if part not in project.partitions:
            continue
        apex_dir = normalize_partition_root(project, part) / "apex"
        if apex_dir.is_dir():
            for entry in sorted(apex_dir.iterdir()):
                if entry.suffix in (".apex", ".capex") or entry.is_dir():
                    names.append(entry.name)
    return sorted(set(names))


def collect_vintf_interfaces(project: MioProject) -> list[str]:
    interfaces: list[str] = []
    hal_block_rx = re.compile(r"<hal\b[^>]*>(.*?)</hal>", re.DOTALL | re.IGNORECASE)
    name_rx = re.compile(r"<name>\s*([^<\s]+)\s*</name>", re.IGNORECASE)
    for part in ("vendor", "system_ext", "system", "product", "odm"):
        if part not in project.partitions:
            continue
        vintf_dir = normalize_partition_root(project, part) / "etc" / "vintf"
        if not vintf_dir.is_dir():
            continue
        for xml in sorted(vintf_dir.rglob("*.xml")):
            if xml.is_file() and not xml.is_symlink():
                text = xml.read_text(encoding="utf-8", errors="replace")
                for block in hal_block_rx.findall(text):
                    for match in name_rx.findall(block):
                        if match not in interfaces:
                            interfaces.append(match)
    return sorted(interfaces)


def collect_device_features(project: MioProject) -> list[str]:
    features: list[str] = []
    for part in ("product", "system", "vendor", "odm", "my_product"):
        if part not in project.partitions:
            continue
        for sub in ("etc/device_features", "etc/permissions"):
            folder = normalize_partition_root(project, part) / sub
            if folder.is_dir():
                for xml in sorted(folder.glob("*.xml")):
                    if xml.is_file() and not xml.is_symlink():
                        features.append(f"{part}/{sub}/{xml.name}")
    return features
