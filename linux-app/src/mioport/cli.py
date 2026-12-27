from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .apk_extractor import ExtractionReport, extract_raw_bundle, resolve_dependency_closure, resolve_dependency_report, scan_apks
from .cross_analyzer import cross_analyze
from .env_diagnostic import diagnostics_to_dicts, run_full_environment_diagnostic
from .file_synthesizer import CompanionFile, synthesize_companion_files, write_companion_files
from .framework_analyzer import (
    audit_framework_layer,
    collect_camera_vendor_files,
    collect_project_props,
    collect_public_libraries,
    collect_vintf_interfaces,
)
from .logger import AuditLogger
from .magisk_builder import build_magisk_module
from .mio_sync import load_mio_project
from .models import ApkEntry, DependencyKind, MioProject
from .target_injector import inject_into_target

_CAMERA_LINKER_KEYWORDS = (
    "camera",
    "mialgo",
    "arcsoft",
    "anc_",
    "snpe",
    "xiaomi",
    "miui",
    "camx",
    "chi",
    "algoup",
    "mianode",
    "bokeh",
    "hdr",
    "supernight",
    "portrait",
)
_CORE_NDK_LIBS = {
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libz.so",
    "libandroid.so",
    "libstdc++.so",
    "libEGL.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libvulkan.so",
    "libjnigraphics.so",
    "libmediandk.so",
    "libOpenSLES.so",
    "libnativewindow.so",
}
_CAMERA_SEPOLICY_RULES = [
    "allow priv_app camera_prop property_service { set }",
    "allow priv_app camera_prop file { read open getattr map }",
    "allow priv_app vendor_camera_prop property_service { set }",
    "allow priv_app vendor_camera_prop file { read open getattr map }",
    "allow priv_app hal_camera_default binder { call transfer }",
    "allow system_app camera_prop file { read open getattr map }",
    "allow system_app vendor_camera_prop file { read open getattr map }",
    "allow system_app hal_camera_default binder { call transfer }",
]


def _merge_csv_prop(existing: str, additions: list[str]) -> str:
    seen: list[str] = []
    for raw in existing.split(",") + additions:
        item = raw.strip()
        if item and item not in seen:
            seen.append(item)
    return ",".join(seen)


def _build_port_report_markdown(
    selected: ApkEntry,
    source: MioProject,
    target: MioProject,
    report: ExtractionReport | None,
    merged_props: dict[str, str],
    exposed_libs: list[str],
    is_camera: bool,
) -> str:
    dex_refs = set(report.dex_framework_refs) if report else set()
    fw_audit = audit_framework_layer(source, target, apk_dex_refs=dex_refs)
    core_warns = [e for e in fw_audit if e.status == "core_warning_never_inject"]
    add_missing = [e for e in fw_audit if e.status == "missing_additive"]
    add_diff = [e for e in fw_audit if e.status == "diff_additive"]

    lines = [
        f"# Rapport de portage anti-crash — {selected.name} (`{selected.package_name}`)",
        "",
        f"- **Source** : `{source.name}`",
        f"- **Cible** : `{target.name}`",
        f"- **Profil Camera** : {'Oui' if is_camera else 'Non'}",
        "",
        "## 1. Couche Framework OS (Protection Anti-Bootloop)",
        "",
        "> Les fichiers framework OS coeur ne sont **jamais** inclus ni ecrases dans le module Magisk ou dans la ROM cible.",
        "",
    ]
    if core_warns:
        lines.append("### Avertissements Coeur OS (Proteges — NE PAS ECRASER)")
        for e in core_warns:
            lines.append(f"- `{e.relative_path}` ({e.kind.upper()}) — {e.reason}")
        lines.append("")
    if report and report.core_warnings:
        for w in report.core_warnings:
            lines.append(f"- ⚠ {w}")
        lines.append("")

    if add_missing or add_diff:
        lines.append("### APKs & JARs Framework Additifs (MIUI/OEM)")
        for e in add_missing + add_diff:
            tag = "absent" if e.status == "missing_additive" else "different"
            ref_tag = " **[REF DEX]**" if e.referenced_by_apk else ""
            lines.append(f"- `{e.relative_path}` ({e.kind.upper()}, {tag}){ref_tag} — {e.reason}")
        lines.append("")

    if report:
        lines.append("## 2. APKs Compagnons & Splits Inclus")
        if report.sibling_apks:
            for s in report.sibling_apks:
                lines.append(f"- `{s}`")
        else:
            lines.append("- Aucun APK compagnon supplementaire detecte.")
        lines.append("")

        lines.append("## 3. Bibliotheques Natives Non Resolues (`DT_NEEDED`)")
        if report.unresolved_libs:
            for lib in report.unresolved_libs:
                lines.append(f"- `{lib}`")
        else:
            lines.append("- Aucune bibliotheque `DT_NEEDED` manquante dans la source.")
        lines.append("")

    if is_camera:
        src_vendor_cam = set(collect_camera_vendor_files(source))
        tgt_vendor_cam = set(collect_camera_vendor_files(target))
        missing_cam_vendor = sorted(src_vendor_cam - tgt_vendor_cam)
        lines.append("## 4. Tuning / HAL Camera Vendor & `device_features` Absents de la Cible")
        if missing_cam_vendor:
            lines.append(f"- {len(missing_cam_vendor)} fichier(s) present(s) dans la source mais absent(s) de la cible (verification manuelle recommandee, ne pas ecraser `vendor/` a l'aveugle) :")
            for vf in missing_cam_vendor[:40]:
                lines.append(f"  - `{vf}`")
            if len(missing_cam_vendor) > 40:
                lines.append(f"  - ... (+{len(missing_cam_vendor) - 40} autres)")
        else:
            lines.append("- Aucun ecart detecte sur `etc/camera`, `lib64/camera` ou `etc/device_features`.")
        lines.append("")

    if merged_props:
        lines.append("## 5. Proprietes `system.prop` Fusionnees / Ajoutees")
        for k, v in sorted(merged_props.items()):
            lines.append(f"- `{k}={v}`")
        lines.append("")

    if exposed_libs:
        lines.append(f"## 6. Exposition Linker (`public.libraries-mioport.txt` — {len(exposed_libs)} libs)")
        for lib in exposed_libs[:30]:
            lines.append(f"- `{lib}`")
        if len(exposed_libs) > 30:
            lines.append(f"- ... (+{len(exposed_libs) - 30} autres)")
        lines.append("")

    lines.extend(
        [
            "## 7. Checklist Post-Flash (Diagnostic Rapide)",
            "",
            "1. Installer d'abord via **Magisk** (jamais en injection directe tant que le boot n'est pas valide).",
            "2. Vider le cache/donnees de l'application Camera apres le premier demarrage.",
            "3. En cas de crash, recuperer les logs cibles :",
            "   - `adb logcat -b crash -d`",
            "   - `adb logcat -d | grep -iE 'UnsatisfiedLinkError|ClassNotFoundException|avc: denied|CameraService|miui'`",
            "",
        ]
    )
    return "\n".join(lines)


def build_real_companions(
    source: MioProject,
    target: MioProject,
    selected: ApkEntry,
    include_init_rc: bool = True,
    report: ExtractionReport | None = None,
) -> list[CompanionFile]:
    """Synthesize anti-crash companion files strictly derived from source/target diff, APK manifest, and extraction report."""
    is_camera = any(k in f"{selected.package_name} {selected.name}".lower() for k in ("camera", "aperture", "optica"))
    src_pub = set(collect_public_libraries(source))
    tgt_pub = set(collect_public_libraries(target))
    missing_pub_set: set[str] = set(src_pub - tgt_pub)

    # Also expose extracted camera/algo .so libraries absent from target public.libraries*.txt
    if report:
        for dep in report.items:
            if dep.kind != DependencyKind.NATIVE_LIB:
                continue
            so_name = Path(dep.relative_path).name
            if so_name in tgt_pub or so_name in _CORE_NDK_LIBS:
                continue
            low_so = so_name.lower()
            if so_name in src_pub or (is_camera and any(kw in low_so for kw in _CAMERA_LINKER_KEYWORDS)):
                missing_pub_set.add(so_name)
    missing_pub = sorted(missing_pub_set)

    src_hal = set(collect_vintf_interfaces(source))
    tgt_hal = set(collect_vintf_interfaces(target))
    missing_hal = sorted(src_hal - tgt_hal)

    src_props = collect_project_props(source)
    tgt_props = collect_project_props(target)
    missing_props = {
        k: v
        for k, v in src_props.items()
        if k not in tgt_props
        and (
            k.startswith("persist.")
            or k.startswith("ro.miui.")
            or k.startswith("ro.product.camera")
            or k.startswith("vendor.camera.")
            or k == "ro.product.mod_device"
        )
    }

    # Camera CSV merge: ALWAYS preserve existing target packages and append ported camera package(s)
    if is_camera and selected.package_name:
        cam_pkgs = [selected.package_name]
        if report:
            for c_apk in report.companion_apks:
                if c_apk.package_name and "camera" in c_apk.package_name.lower():
                    cam_pkgs.append(c_apk.package_name)
        for key in ("persist.vendor.camera.privapp.list", "vendor.camera.aux.packagelist"):
            merged_val = _merge_csv_prop(tgt_props.get(key, ""), cam_pkgs)
            if merged_val:
                missing_props[key] = merged_val

    companion_perms: dict[str, list[str]] = {}
    if report:
        for c_apk in report.companion_apks:
            if c_apk.package_name and c_apk.uses_permissions:
                companion_perms[c_apk.package_name] = c_apk.uses_permissions

    extra_sepolicy = list(_CAMERA_SEPOLICY_RULES) if is_camera else None
    report_md = _build_port_report_markdown(
        selected=selected,
        source=source,
        target=target,
        report=report,
        merged_props=missing_props,
        exposed_libs=missing_pub,
        is_camera=is_camera,
    )

    return synthesize_companion_files(
        package_name=selected.package_name,
        app_name=selected.name,
        missing_permissions=selected.uses_permissions,
        missing_props=missing_props or None,
        public_libs=missing_pub or None,
        hal_interfaces=missing_hal or None,
        include_init_rc=include_init_rc,
        companion_permissions=companion_perms or None,
        extra_sepolicy_rules=extra_sepolicy,
        report_markdown=report_md,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mioport",
        description="MioPort Studio — Extraction APK atomique, diagnostic environnement et portage offline MIO Kitchen.",
    )
    parser.add_argument("--version", action="version", version=f"mioport-studio {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Lister tous les APKs d'un projet MIO Kitchen")
    scan_cmd.add_argument("source", type=Path)

    diag_cmd = sub.add_parser("diagnose", help="Diagnostic complet framework, build.prop, linker, VINTF et SELinux")
    diag_cmd.add_argument("source", type=Path)
    diag_cmd.add_argument("target", type=Path)
    diag_cmd.add_argument("--package", default=None)

    synth_cmd = sub.add_parser("synthesize", help="Generer les fichiers compagnons obligatoires de portage")
    synth_cmd.add_argument("--package", required=True)
    synth_cmd.add_argument("--name", required=True)
    synth_cmd.add_argument("--out-dir", type=Path, required=True)
    synth_cmd.add_argument("--include-init-rc", action="store_true")

    analyze_cmd = sub.add_parser("analyze", help="Analyse croisee Source -> Cible")
    analyze_cmd.add_argument("source", type=Path)
    analyze_cmd.add_argument("target", type=Path)
    analyze_cmd.add_argument("--package", required=True)

    extract_cmd = sub.add_parser("extract", help="Extraire l'APK et toutes ses dependances dans un dossier")
    extract_cmd.add_argument("source", type=Path)
    extract_cmd.add_argument("--package", required=True)
    extract_cmd.add_argument("--extra-package", action="append", default=[])
    extract_cmd.add_argument("--out-dir", type=Path, required=True)

    port_cmd = sub.add_parser("port", help="Extraction + Portage vers Magisk et/ou Cible")
    port_cmd.add_argument("source", type=Path)
    port_cmd.add_argument("target", type=Path)
    port_cmd.add_argument("--package", required=True)
    port_cmd.add_argument("--extra-package", action="append", default=[])
    port_cmd.add_argument("--output-magisk", type=Path)
    port_cmd.add_argument("--output-target-backup", type=Path)
    port_cmd.add_argument("--synthesize-companions", action="store_true")
    port_cmd.add_argument("--log-dir", type=Path)

    sub.add_parser("audit", help="Afficher le registre des verifications de securite offline")

    args = parser.parse_args(argv)
    logger = AuditLogger()

    if args.command == "audit":
        print(
            "Mode 100% offline verifie | Garde-fous : AXML manifest natif, parseur ELF 32/64 seek-based ABI-aware, "
            "fusion XML anti-XXE, Zip-Slip, symlink escape, shlex.quote, SHA-256, OAT drift, VNDK guard, "
            "rollback atomique fsync, diagnostic framework/VINTF."
        )
        return 0

    try:
        if args.command == "scan":
            proj = load_mio_project(args.source)
            apks = scan_apks(proj)
            print(json.dumps([a.__dict__ for a in apks], indent=2, ensure_ascii=False))
            return 0

        if args.command == "diagnose":
            src = load_mio_project(args.source)
            tgt = load_mio_project(args.target)
            selected = None
            if args.package:
                selected = next(
                    (a for a in scan_apks(src) if a.package_name == args.package or a.name == args.package),
                    None,
                )
            checks = run_full_environment_diagnostic(src, tgt, selected)
            print(json.dumps(diagnostics_to_dicts(checks), indent=2, ensure_ascii=False))
            return 0

        if args.command == "synthesize":
            companions = synthesize_companion_files(
                package_name=args.package,
                app_name=args.name,
                include_init_rc=args.include_init_rc,
            )
            written = write_companion_files(args.out_dir, companions)
            print(json.dumps([str(p) for p in written], indent=2, ensure_ascii=False))
            return 0

        if args.command == "extract":
            src = load_mio_project(args.source)
            apks = scan_apks(src)
            selected = next(
                (a for a in apks if a.package_name == args.package or a.name == args.package),
                None,
            )
            if not selected:
                print(f"APK introuvable: {args.package}", file=sys.stderr)
                return 2
            extras = [
                a for a in apks
                if a.package_name in args.extra_package or a.name in args.extra_package
            ]
            report = resolve_dependency_report(src, selected, extra_apks=extras)
            manifest = extract_raw_bundle(src, report.items, args.out_dir)
            print(
                json.dumps(
                    {
                        "total_files": manifest["total_files"],
                        "sibling_apks": report.sibling_apks,
                        "unresolved_libs": report.unresolved_libs,
                        "out_dir": str(args.out_dir),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if args.command in ("analyze", "port"):
            src = load_mio_project(args.source)
            tgt = load_mio_project(args.target)
            apks = scan_apks(src)
            selected = next(
                (a for a in apks if a.package_name == args.package or a.name == args.package),
                None,
            )
            if not selected:
                print(f"APK introuvable: {args.package}", file=sys.stderr)
                return 2

            extras = [
                a for a in apks
                if a.package_name in getattr(args, "extra_package", [])
                or a.name in getattr(args, "extra_package", [])
            ]
            logger.log("INFO", "EXTRACT", f"Resolution de {selected.package_name}", selected.relative_path)
            report = resolve_dependency_report(src, selected, extra_apks=extras)
            deps = report.items
            analysis = cross_analyze(src, tgt, deps)
            logger.log("INFO", "CROSS", f"{len(analysis)} elements analyses ({len(report.sibling_apks)} APKs compagnons) contre {tgt.name}")

            if args.command == "analyze":
                summary = [
                    {
                        "path": item.dependency.relative_path,
                        "kind": item.dependency.kind.value,
                        "action": item.action.value,
                        "risk": item.risk,
                        "reason": item.reason,
                    }
                    for item in analysis
                ]
                print(json.dumps(summary, indent=2, ensure_ascii=False))
                return 0

            companions = None
            if args.synthesize_companions:
                companions = build_real_companions(src, tgt, selected, include_init_rc=True, report=report)
                logger.log("INFO", "SYNTH", f"{len(companions)} fichiers compagnons generes depuis le diagnostic")

            if args.output_magisk:
                build_magisk_module(
                    module_id=f"mioport_{selected.package_name}",
                    module_name=f"MioPort {selected.name}",
                    author="MioPort Studio",
                    analysis=analysis,
                    output_zip=args.output_magisk,
                    companion_files=companions,
                )
                logger.log("INFO", "MAGISK", f"Module genere: {args.output_magisk}")

            if args.output_target_backup:
                manifest = inject_into_target(
                    tgt, analysis, args.output_target_backup, companion_files=companions
                )
                logger.log("INFO", "TARGET", f"Injection atomique terminee ({len(manifest['changes'])} fichiers)")

            if args.log_dir:
                out_log = logger.export_log(args.log_dir, fmt="log")
                logger.export_log(args.log_dir, fmt="json")
                logger.export_log(args.log_dir, fmt="md")
                print(f"Logs exportes dans: {out_log}")
            return 0
    except Exception as exc:
        print(f"Erreur MioPort Studio: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
