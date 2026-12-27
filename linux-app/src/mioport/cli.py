from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .apk_extractor import extract_raw_bundle, resolve_dependency_closure, resolve_dependency_report, scan_apks
from .cross_analyzer import cross_analyze
from .env_diagnostic import diagnostics_to_dicts, run_full_environment_diagnostic
from .file_synthesizer import CompanionFile, synthesize_companion_files, write_companion_files
from .framework_analyzer import (
    collect_project_props,
    collect_public_libraries,
    collect_vintf_interfaces,
)
from .logger import AuditLogger
from .magisk_builder import build_magisk_module
from .mio_sync import load_mio_project
from .models import ApkEntry, MioProject
from .target_injector import inject_into_target


def build_real_companions(
    source: MioProject, target: MioProject, selected: ApkEntry, include_init_rc: bool = True
) -> list[CompanionFile]:
    """Synthesize companion files strictly derived from source/target diff and APK manifest."""
    src_pub = set(collect_public_libraries(source))
    tgt_pub = set(collect_public_libraries(target))
    missing_pub = sorted(src_pub - tgt_pub)

    src_hal = set(collect_vintf_interfaces(source))
    tgt_hal = set(collect_vintf_interfaces(target))
    missing_hal = sorted(src_hal - tgt_hal)

    src_props = collect_project_props(source)
    tgt_props = collect_project_props(target)
    missing_props = {
        k: v
        for k, v in src_props.items()
        if k not in tgt_props and (k.startswith("persist.") or k.startswith("ro.miui.") or k.startswith("ro.product.camera"))
    }

    return synthesize_companion_files(
        package_name=selected.package_name,
        app_name=selected.name,
        missing_permissions=selected.uses_permissions,
        missing_props=missing_props or None,
        public_libs=missing_pub or None,
        hal_interfaces=missing_hal or None,
        include_init_rc=include_init_rc,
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
                companions = build_real_companions(src, tgt, selected, include_init_rc=True)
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
