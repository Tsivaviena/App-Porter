from __future__ import annotations

from pathlib import Path
from typing import Optional

from .apk_extractor import ProjectIndex
from .framework_analyzer import is_core_framework_file
from .mio_sync import normalize_partition_root
from .models import (
    CrossAnalysisItem,
    DependencyItem,
    DependencyKind,
    MioProject,
    PortAction,
)
from .security import safe_join, sha256_file
from .xml_merger import merge_android_xml


def cross_analyze(
    source: MioProject,
    target: MioProject,
    dependencies: list[DependencyItem],
    target_index: Optional[ProjectIndex] = None,
) -> list[CrossAnalysisItem]:
    """Compare every dependency against target ROM (same & cross-partition) with surgical XML merging."""
    results: list[CrossAnalysisItem] = []

    for dep in dependencies:
        src_rel_inside = dep.relative_path.split("/", 1)[1]
        src_root = normalize_partition_root(source, dep.partition)
        src_path = safe_join(src_root, src_rel_inside)

        src_sha = dep.sha256
        if not src_sha and src_path.is_file() and not src_path.is_symlink():
            src_sha = sha256_file(src_path)
            dep.sha256 = src_sha

        tgt_root = normalize_partition_root(target, dep.partition)
        tgt_path = safe_join(tgt_root, src_rel_inside)
        tgt_exists = tgt_path.is_file() and not tgt_path.is_symlink()
        tgt_part: Optional[str] = dep.partition if tgt_exists else None

        # Cross-partition fallback for native libs that moved between system / system_ext / product / vendor
        if not tgt_exists and dep.kind == DependencyKind.NATIVE_LIB and target_index is not None:
            is_64 = "lib64/" in dep.relative_path or (dep.abi is not None and "64" in dep.abi)
            match = target_index.shared_libs.get((is_64, Path(dep.relative_path).name))
            if match:
                tgt_part, tgt_path = match
                tgt_exists = True

        tgt_sha = sha256_file(tgt_path) if tgt_exists else None
        merged_content: str | None = None
        dep_filename = Path(dep.relative_path).name
        is_fw_path = "/framework/" in dep.relative_path
        is_core_fw = is_fw_path and is_core_framework_file(dep_filename)

        if dep.kind == DependencyKind.OAT_ARTIFACT:
            action = PortAction.STRIP_OAT
            risk = "medium"
            reason = "Artefact ART/OAT lie au boot image source : suppression recommandee pour eviter SIGABRT."
        elif tgt_exists and tgt_sha == src_sha:
            action = PortAction.SKIP_IDENTICAL
            risk = "low"
            if tgt_part and tgt_part != dep.partition:
                reason = f"Identique bit-a-bit (SHA-256) deja present dans {tgt_part} (cible)."
            else:
                reason = "Identique bit-a-bit (SHA-256) dans la ROM cible."
        elif is_core_fw:
            action = PortAction.MANUAL_REVIEW
            risk = "critical"
            reason = "Framework OS coeur : NE JAMAIS ecraser (risque bootloop). Conserver la version cible."
        elif dep.is_vendor and tgt_exists and tgt_sha != src_sha:
            action = PortAction.CONFLICT_VENDOR
            risk = "critical"
            reason = "Difference detectee dans vendor/odm : ne jamais ecraser vendor directement ; utiliser shim ou verification HAL."
        elif dep.is_vendor and not tgt_exists:
            action = PortAction.PORT_WITH_SHIM
            risk = "high"
            reason = "Dependance vendor absente de la cible : verification VNDK et montage overlay requis."
        elif dep.kind in (DependencyKind.PRIVAPP_XML, DependencyKind.SYSCONFIG_XML, DependencyKind.DEFAULT_PERM_XML) and tgt_exists:
            action = PortAction.MERGE_XML
            risk = "medium"
            reason = "XML deja present dans la cible : fusion chirurgicale des balises effectuee sans perte."
            if src_path.is_file():
                merged_content = merge_android_xml(
                    tgt_path.read_text(encoding="utf-8", errors="replace"),
                    src_path.read_text(encoding="utf-8", errors="replace"),
                )
        elif dep.kind == DependencyKind.SEPOLICY:
            action = PortAction.PATCH_SEPOLICY
            risk = "high"
            reason = "Regle SELinux a convertir en sepolicy.rule (Magisk) ou fusionner dans la cible."
        elif tgt_exists and tgt_sha != src_sha:
            action = PortAction.REPLACE_SYSTEM_ONLY
            risk = "medium"
            if is_fw_path:
                reason = "Framework additif different dans la cible : tester la compatibilite via Magisk avant injection."
            elif tgt_part and tgt_part != dep.partition:
                reason = f"Version differente trouvee dans {tgt_part} (cible) : verification ABI/compatibilite."
            else:
                reason = "Version differente presente dans la partition systeme cible."
        else:
            action = PortAction.INCLUDE_NEW
            risk = "low"
            if is_fw_path:
                reason = "Framework additif absent de la cible : inclusion propre avec conservation fs_config et SELinux."
            else:
                reason = "Absent de la cible : inclusion propre avec conservation fs_config et SELinux."

        results.append(
            CrossAnalysisItem(
                dependency=dep,
                target_exists=tgt_exists,
                target_sha256=tgt_sha,
                target_partition=tgt_part,
                action=action,
                risk=risk,
                reason=reason,
                source_path=src_path if src_path.is_file() else None,
                target_path=tgt_path if tgt_exists else None,
                merged_content=merged_content,
            )
        )

    return results
