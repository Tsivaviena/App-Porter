from __future__ import annotations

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
) -> list[CrossAnalysisItem]:
    """Compare every dependency against target ROM (especially vendor/VNDK) with surgical XML merging."""
    results: list[CrossAnalysisItem] = []

    for dep in dependencies:
        src_rel_inside = dep.relative_path.split("/", 1)[1]
        src_root = normalize_partition_root(source, dep.partition)
        src_path = safe_join(src_root, src_rel_inside)

        tgt_root = normalize_partition_root(target, dep.partition)
        tgt_path = safe_join(tgt_root, src_rel_inside)
        tgt_exists = tgt_path.is_file() and not tgt_path.is_symlink()
        tgt_sha = sha256_file(tgt_path) if tgt_exists else None
        merged_content: str | None = None

        if dep.kind == DependencyKind.OAT_ARTIFACT:
            action = PortAction.STRIP_OAT
            risk = "medium"
            reason = "Artefact ART/OAT lie au boot image source : suppression recommandee pour eviter SIGABRT."
        elif tgt_exists and tgt_sha == dep.sha256:
            action = PortAction.SKIP_IDENTICAL
            risk = "low"
            reason = "Identique bit-a-bit (SHA-256) dans la ROM cible."
        elif dep.is_vendor and tgt_exists and tgt_sha != dep.sha256:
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
        elif tgt_exists and tgt_sha != dep.sha256:
            action = PortAction.REPLACE_SYSTEM_ONLY
            risk = "medium"
            reason = "Version differente presente dans la partition systeme cible."
        else:
            action = PortAction.INCLUDE_NEW
            risk = "low"
            reason = "Absent de la cible : inclusion propre avec conservation fs_config et SELinux."

        results.append(
            CrossAnalysisItem(
                dependency=dep,
                target_exists=tgt_exists,
                target_sha256=tgt_sha,
                target_partition=dep.partition if tgt_exists else None,
                action=action,
                risk=risk,
                reason=reason,
                source_path=src_path if src_path.is_file() else None,
                target_path=tgt_path if tgt_exists else None,
                merged_content=merged_content,
            )
        )

    return results
