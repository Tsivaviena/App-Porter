from __future__ import annotations

from dataclasses import asdict, dataclass

from .framework_analyzer import (
    audit_framework_layer,
    collect_apex_names,
    collect_device_features,
    collect_framework_apks,
    collect_framework_jars,
    collect_project_props,
    collect_public_libraries,
    collect_vintf_interfaces,
    is_core_framework_file,
)
from .models import ApkEntry, MioProject


@dataclass(frozen=True)
class DiagnosticCheck:
    check_id: str
    domain: str
    status: str  # ok | warn | critical
    title: str
    source_value: str
    target_value: str
    detail: str
    suggested_file: str | None = None


def run_full_environment_diagnostic(
    source: MioProject,
    target: MioProject,
    apk: ApkEntry | None = None,
) -> list[DiagnosticCheck]:
    """Perform a complete offline 6-domain diagnosis of source vs target ROM."""
    checks: list[DiagnosticCheck] = []

    src_props = collect_project_props(source)
    tgt_props = collect_project_props(target)

    # 1. Props & SDK environment
    src_sdk = src_props.get("ro.build.version.sdk", "?")
    tgt_sdk = tgt_props.get("ro.build.version.sdk", "?")
    checks.append(
        DiagnosticCheck(
            check_id="env-sdk",
            domain="props",
            status="ok" if src_sdk == tgt_sdk else "warn",
            title="Niveau API Android (ro.build.version.sdk)",
            source_value=src_sdk,
            target_value=tgt_sdk,
            detail="Un ecart de SDK impose de verifier les APIs hidden et les permissions privees.",
            suggested_file="system.prop" if src_sdk != tgt_sdk else None,
        )
    )

    src_vndk = src_props.get("ro.vndk.version", src_props.get("ro.product.vndk.version", "?"))
    tgt_vndk = tgt_props.get("ro.vndk.version", tgt_props.get("ro.product.vndk.version", "?"))
    checks.append(
        DiagnosticCheck(
            check_id="env-vndk",
            domain="linker",
            status="ok" if src_vndk == tgt_vndk else "critical",
            title="Version VNDK / Linker namespace",
            source_value=src_vndk,
            target_value=tgt_vndk,
            detail="Les libs natives liees au VNDK source peuvent manquer des symboles sur le VNDK cible.",
            suggested_file="public.libraries-mioport.txt" if src_vndk != tgt_vndk else None,
        )
    )

    # 2. Framework APKs & JARs (separating core OS bootloop risks from additive MIUI/OEM layers)
    fw_audit = audit_framework_layer(source, target)
    src_fw_apks = collect_framework_apks(source)
    tgt_fw_apks = collect_framework_apks(target)
    core_apk_warns = [e.filename for e in fw_audit if e.kind == "apk" and e.status == "core_warning_never_inject"]
    additive_apk_gaps = [e.filename for e in fw_audit if e.kind == "apk" and e.status in ("missing_additive", "diff_additive")]
    if core_apk_warns:
        fw_apk_status = "critical"
        fw_apk_detail = (
            f"NE JAMAIS ECRASER (bootloop) : {', '.join(core_apk_warns[:4])}."
            + (f" | Additifs MIUI/OEM a verifier : {', '.join(additive_apk_gaps[:4])}" if additive_apk_gaps else "")
        )
    elif additive_apk_gaps:
        fw_apk_status = "warn"
        fw_apk_detail = f"APKs framework additifs absents/differents : {', '.join(additive_apk_gaps[:6])}"
    else:
        fw_apk_status = "ok"
        fw_apk_detail = "Couche framework/*.apk alignee."
    checks.append(
        DiagnosticCheck(
            check_id="env-framework-apks",
            domain="framework",
            status=fw_apk_status,
            title="APKs dans framework/ (framework-res, miuisystem, etc.)",
            source_value=f"{len(src_fw_apks)} APKs",
            target_value=f"{len(tgt_fw_apks)} APKs ({len(additive_apk_gaps)} additifs, {len(core_apk_warns)} coeur)",
            detail=fw_apk_detail,
            suggested_file="CAMERA_PORT_REPORT.md" if (core_apk_warns or additive_apk_gaps) else None,
        )
    )

    src_jars = {p.split("/")[-1] for p in collect_framework_jars(source)}
    tgt_jars = {p.split("/")[-1] for p in collect_framework_jars(target)}
    missing_jars = sorted(src_jars - tgt_jars)
    core_jar_warns = [e.filename for e in fw_audit if e.kind == "jar" and e.status == "core_warning_never_inject"]
    if apk and apk.uses_libraries:
        needed_missing = [j for j in apk.uses_libraries if f"{j}.jar" in missing_jars or j in missing_jars]
    else:
        needed_missing = [j for j in missing_jars if not is_core_framework_file(j)][:8]
    jar_status = "critical" if (needed_missing or core_jar_warns) else "ok"
    jar_detail_parts = []
    if needed_missing:
        jar_detail_parts.append(f"JAR additifs absents : {', '.join(needed_missing[:6])}")
    if core_jar_warns:
        jar_detail_parts.append(f"JAR coeur proteges (ne pas ecraser) : {', '.join(core_jar_warns[:4])}")
    checks.append(
        DiagnosticCheck(
            check_id="env-framework-jars",
            domain="framework",
            status=jar_status,
            title="JAR framework externes (BOOTCLASSPATH / uses-library)",
            source_value=f"{len(src_jars)} JARs",
            target_value=f"{len(tgt_jars)} JARs ({len(missing_jars)} absents)",
            detail=" | ".join(jar_detail_parts) if jar_detail_parts else "Tous les JAR requis sont presents.",
            suggested_file="sysconfig/mioport-hiddenapi.xml" if needed_missing else None,
        )
    )

    # 3. Linker public.libraries.txt
    src_pub = set(collect_public_libraries(source))
    tgt_pub = set(collect_public_libraries(target))
    missing_pub = sorted(src_pub - tgt_pub)
    checks.append(
        DiagnosticCheck(
            check_id="env-public-libs",
            domain="linker",
            status="ok" if not missing_pub else "warn",
            title="Bibliotheques publiques exposees (public.libraries.txt)",
            source_value=f"{len(src_pub)} libs",
            target_value=f"{len(tgt_pub)} libs ({len(missing_pub)} absentes)",
            detail=(
                "Exposition namespace alignee."
                if not missing_pub
                else f"Libs non exposees dans la cible : {', '.join(missing_pub[:6])}"
            ),
            suggested_file="public.libraries-mioport.txt" if missing_pub else None,
        )
    )

    # 4. APEX runtime
    src_apex = set(collect_apex_names(source))
    tgt_apex = set(collect_apex_names(target))
    missing_apex = sorted(src_apex - tgt_apex)
    checks.append(
        DiagnosticCheck(
            check_id="env-apex",
            domain="linker",
            status="ok" if not missing_apex else "warn",
            title="Modules APEX systeme & runtime ART",
            source_value=f"{len(src_apex)} APEX",
            target_value=f"{len(tgt_apex)} APEX ({len(missing_apex)} absents)",
            detail=(
                "Inventaire APEX coherent."
                if not missing_apex
                else f"APEX absents : {', '.join(missing_apex[:5])}"
            ),
        )
    )

    # 5. VINTF / HAL interfaces
    src_hal = set(collect_vintf_interfaces(source))
    tgt_hal = set(collect_vintf_interfaces(target))
    missing_hal = sorted(src_hal - tgt_hal)
    checks.append(
        DiagnosticCheck(
            check_id="env-vintf",
            domain="hal",
            status="ok" if not missing_hal else "critical",
            title="Interfaces HAL / VINTF (HIDL & AIDL)",
            source_value=f"{len(src_hal)} interfaces",
            target_value=f"{len(tgt_hal)} interfaces ({len(missing_hal)} absentes)",
            detail=(
                "Matrice VINTF compatible."
                if not missing_hal
                else f"Interfaces manquantes : {', '.join(missing_hal[:5])}"
            ),
            suggested_file="vintf_fragment.xml" if missing_hal else None,
        )
    )

    # 6. Device features & permissions
    src_feat = {p.split("/")[-1] for p in collect_device_features(source)}
    tgt_feat = {p.split("/")[-1] for p in collect_device_features(target)}
    missing_feat = sorted(src_feat - tgt_feat)
    checks.append(
        DiagnosticCheck(
            check_id="env-features",
            domain="features",
            status="ok" if not missing_feat else "warn",
            title="Feature flags & device_features XML",
            source_value=f"{len(src_feat)} XML",
            target_value=f"{len(tgt_feat)} XML ({len(missing_feat)} absents)",
            detail=(
                "Profils hardware presents."
                if not missing_feat
                else f"XML absents : {', '.join(missing_feat[:5])}"
            ),
            suggested_file="privapp-permissions-mioport.xml" if missing_feat else None,
        )
    )

    # 7. SELinux / sharedUserId signature check
    if apk and apk.shared_user_id:
        checks.append(
            DiagnosticCheck(
                check_id="env-signature",
                domain="security",
                status="critical",
                title="Signature plateforme & sharedUserId",
                source_value=apk.shared_user_id,
                target_value="Verification cle requise",
                detail="L'APK demande un UID systeme partage : les cles plateforme source/cible doivent correspondre.",
                suggested_file="sepolicy.rule",
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                check_id="env-signature",
                domain="security",
                status="ok",
                title="Signature plateforme & sharedUserId",
                source_value="Isolé (aucun sharedUserId)",
                target_value="Compatible",
                detail="Pas de blocage sharedUserId detecte.",
            )
        )

    return checks


def diagnostics_to_dicts(checks: list[DiagnosticCheck]) -> list[dict]:
    return [asdict(c) for c in checks]
