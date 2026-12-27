from __future__ import annotations

from dataclasses import dataclass
import re
from pathlib import Path

from .mio_sync import normalize_partition_root
from .models import MioProject
from .security import sha256_file

FRAMEWORK_PARTITIONS = ("system", "system_ext", "product", "mi_ext", "my_product", "vendor", "odm")

# Core OS framework files whose bytecode/resources are tightly coupled to the target ROM
# boot image and zygote. Overwriting them via Magisk or direct injection causes bootloops.
CORE_FRAMEWORK_BLOCKLIST = frozenset(
    {
        "framework-res.apk",
        "framework.jar",
        "services.jar",
        "core-oj.jar",
        "core-libart.jar",
        "ext.jar",
        "telephony-common.jar",
        "voip-common.jar",
        "ims-common.jar",
        "wifi-service.jar",
        "service-wifi.jar",
        "framework-wifi.jar",
        "framework-telephony.jar",
        "framework-connectivity.jar",
        "framework-bluetooth.jar",
        "apache-xml.jar",
        "bouncycastle.jar",
        "conscrypt.jar",
        "okhttp.jar",
        "android.hidl.base-v1.0-java.jar",
        "android.hidl.manager-v1.0-java.jar",
    }
)


@dataclass(frozen=True)
class FrameworkAuditEntry:
    relative_path: str
    filename: str
    kind: str  # "apk" | "jar"
    is_core: bool
    status: str  # "identical" | "missing_additive" | "diff_additive" | "core_warning_never_inject"
    source_sha256: str
    target_path: str | None
    target_sha256: str | None
    referenced_by_apk: bool = False
    reason: str = ""


def is_core_framework_file(filename: str) -> bool:
    """Return True if filename is a core OS framework APK/JAR that must never be overwritten."""
    low = Path(filename).name.lower()
    if low in CORE_FRAMEWORK_BLOCKLIST:
        return True
    if low.startswith("boot-") and low.endswith(".jar"):
        return True
    return False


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
    for part in FRAMEWORK_PARTITIONS:
        if part not in project.partitions:
            continue
        fw_dir = normalize_partition_root(project, part) / "framework"
        if fw_dir.is_dir():
            for jar in sorted(fw_dir.glob("*.jar")):
                if jar.is_file() and not jar.is_symlink():
                    jars.append(f"{part}/framework/{jar.name}")
    return jars


def collect_framework_apks(project: MioProject) -> list[str]:
    """List every <partition>/framework/*.apk (framework-res, miuisystem, framework-ext-res, etc.)."""
    apks: list[str] = []
    for part in FRAMEWORK_PARTITIONS:
        if part not in project.partitions:
            continue
        fw_dir = normalize_partition_root(project, part) / "framework"
        if fw_dir.is_dir():
            for apk in sorted(fw_dir.glob("*.apk")):
                if apk.is_file() and not apk.is_symlink():
                    apks.append(f"{part}/framework/{apk.name}")
    return apks


def _map_framework_files(project: MioProject) -> dict[str, tuple[str, Path]]:
    """Map lowercase filename -> (relative_path, full_path) across all framework APKs and JARs."""
    mapping: dict[str, tuple[str, Path]] = {}
    for part in FRAMEWORK_PARTITIONS:
        if part not in project.partitions:
            continue
        fw_dir = normalize_partition_root(project, part) / "framework"
        if not fw_dir.is_dir():
            continue
        for entry in sorted(fw_dir.iterdir()):
            if entry.is_file() and not entry.is_symlink() and entry.suffix.lower() in (".apk", ".jar"):
                rel = f"{part}/framework/{entry.name}"
                mapping.setdefault(entry.name.lower(), (rel, entry))
    return mapping


def audit_framework_layer(
    source: MioProject,
    target: MioProject,
    apk_dex_refs: set[str] | None = None,
) -> list[FrameworkAuditEntry]:
    """Compare source vs target framework APKs and JARs, protecting core OS files from bootloops."""
    src_files = _map_framework_files(source)
    tgt_files = _map_framework_files(target)
    refs_low = {r.lower() for r in (apk_dex_refs or set())}
    entries: list[FrameworkAuditEntry] = []

    for low_name in sorted(src_files.keys()):
        src_rel, src_path = src_files[low_name]
        filename = src_path.name
        kind = "apk" if src_path.suffix.lower() == ".apk" else "jar"
        core = is_core_framework_file(filename)
        stem_low = src_path.stem.lower()
        referenced = (low_name in refs_low) or (stem_low in refs_low)

        src_sha = sha256_file(src_path)
        tgt_match = tgt_files.get(low_name)
        tgt_rel = tgt_match[0] if tgt_match else None
        tgt_sha = sha256_file(tgt_match[1]) if tgt_match else None

        if tgt_match and tgt_sha == src_sha:
            status = "identical"
            reason = "Identique bit-a-bit (SHA-256) dans la ROM cible."
        elif core:
            status = "core_warning_never_inject"
            reason = "Framework OS coeur : NE JAMAIS ecraser (risque de bootloop)."
        elif not tgt_match:
            status = "missing_additive"
            reason = f"{kind.upper()} framework additif absent de la cible : inclusion sure si requis."
        else:
            status = "diff_additive"
            reason = f"{kind.upper()} framework additif different dans la cible ({tgt_rel}) : tester via Magisk."

        entries.append(
            FrameworkAuditEntry(
                relative_path=src_rel,
                filename=filename,
                kind=kind,
                is_core=core,
                status=status,
                source_sha256=src_sha,
                target_path=tgt_rel,
                target_sha256=tgt_sha,
                referenced_by_apk=referenced,
                reason=reason,
            )
        )
    return entries


def collect_camera_vendor_files(project: MioProject) -> list[str]:
    """List camera tuning configs, vendor camera HAL libs, and device_features XMLs."""
    found: list[str] = []
    for part in ("vendor", "odm", "product", "system", "system_ext", "my_product"):
        if part not in project.partitions:
            continue
        p_root = normalize_partition_root(project, part)
        for sub in ("etc/camera", "lib64/camera", "lib/camera", "etc/device_features"):
            folder = p_root / sub
            if not folder.is_dir():
                continue
            for item in sorted(folder.rglob("*")):
                if item.is_file() and not item.is_symlink():
                    found.append(f"{part}/{item.relative_to(p_root).as_posix()}")
    return found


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
