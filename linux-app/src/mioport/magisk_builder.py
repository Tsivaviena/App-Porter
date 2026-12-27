from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

from .file_synthesizer import CompanionFile
from .models import CrossAnalysisItem, DependencyKind, PortAction
from .security import assert_safe_relative_path, safe_shell_arg

_OCTAL_MODE_RE = re.compile(r"^[0-7]{3,4}$")

_UPDATE_BINARY = """#!/sbin/sh
OUTFD=$2
ZIPFILE=$3
ui_print() { echo "ui_print $1" >&"$OUTFD"; echo "ui_print" >&"$OUTFD"; }
if [ -f /data/adb/magisk/util_functions.sh ]; then
  . /data/adb/magisk/util_functions.sh
  install_module
  exit 0
fi
ui_print "! Magisk util_functions.sh introuvable — installez depuis l'application Magisk."
exit 1
"""


def _clean_prop_line(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()


def _safe_mode(mode: str | None) -> str:
    return mode if (mode and _OCTAL_MODE_RE.match(mode)) else "0644"


def _write_exec(zf: zipfile.ZipFile, name: str, content: str) -> None:
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix
    info.external_attr = 0o100755 << 16
    zf.writestr(info, content.encode("utf-8"))


def build_magisk_module(
    module_id: str,
    module_name: str,
    author: str,
    analysis: list[CrossAnalysisItem],
    output_zip: Path,
    companion_files: list[CompanionFile] | None = None,
) -> Path:
    """Create a flashable offline Magisk module ZIP (App + Recovery ready) with merged XMLs and SHA256SUMS."""
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in module_id).strip("_") or "mioport_module"

    module_prop = (
        f"id={safe_id}\n"
        f"name={_clean_prop_line(module_name)}\n"
        f"version=v1.1.0\n"
        f"versionCode=110\n"
        f"author={_clean_prop_line(author)}\n"
        f"description=Portage atomique offline genere par MioPort Studio\n"
    )

    customize_lines = [
        "SKIPUNZIP=0",
        'ui_print "- Installation du module MioPort Studio"',
        'set_perm_recursive "$MODPATH/system" 0 0 0755 0644',
    ]
    replace_dirs: list[str] = []
    sepolicy_seen: set[str] = set()
    sepolicy_lines = ["# Regles generees par MioPort Studio"]
    manifest_entries = []
    sha_lines = []
    written_paths: set[str] = set()

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("module.prop", module_prop)
        zf.writestr("META-INF/com/google/android/updater-script", "#MAGISK\n")
        _write_exec(zf, "META-INF/com/google/android/update-binary", _UPDATE_BINARY)

        for item in analysis:
            if item.action in (
                PortAction.SKIP_IDENTICAL,
                PortAction.STRIP_OAT,
                PortAction.CONFLICT_VENDOR,
                PortAction.MANUAL_REVIEW,
            ):
                continue

            clean_rel = assert_safe_relative_path(item.dependency.relative_path)
            zip_rel = clean_rel if clean_rel.startswith("system/") else f"system/{clean_rel}"

            if item.action == PortAction.MERGE_XML and item.merged_content is not None:
                data = item.merged_content.encode("utf-8")
                digest = hashlib.sha256(data).hexdigest()
                action_label = "merge_xml"
            else:
                if item.source_path is None or not item.source_path.is_file():
                    continue
                data = item.source_path.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                action_label = item.action.value

            if item.dependency.kind == DependencyKind.APK and item.action == PortAction.REPLACE_SYSTEM_ONLY:
                parent_dir = "/" + str(Path(zip_rel).parent).replace("\\", "/")
                if parent_dir not in replace_dirs:
                    replace_dirs.append(parent_dir)

            zf.writestr(zip_rel, data)
            written_paths.add(zip_rel)
            sha_lines.append(f"{digest}  {zip_rel}")

            mode = _safe_mode(item.dependency.fs_config.mode if item.dependency.fs_config else "0644")
            uid = int(item.dependency.fs_config.uid) if item.dependency.fs_config else 0
            gid = int(item.dependency.fs_config.gid) if item.dependency.fs_config else 0
            ctx = item.dependency.selinux_context or "u:object_r:system_file:s0"
            customize_lines.append(
                f'[ -e "$MODPATH/"{safe_shell_arg(zip_rel)} ] && set_perm "$MODPATH/"{safe_shell_arg(zip_rel)} {uid} {gid} {mode} {safe_shell_arg(ctx)}'
            )
            manifest_entries.append(
                {
                    "path": zip_rel,
                    "action": action_label,
                    "sha256": digest,
                    "selinux": ctx,
                }
            )

        extra_prop_lines: list[str] = []
        for cf in companion_files or []:
            clean_rel = assert_safe_relative_path(cf.relative_path)
            if clean_rel == "sepolicy.rule":
                for line in cf.content.splitlines():
                    stripped = line.strip()
                    if stripped and stripped not in sepolicy_seen:
                        sepolicy_lines.append(stripped)
                        sepolicy_seen.add(stripped)
                continue
            if clean_rel == "system.prop":
                extra_prop_lines.append(cf.content.strip())
                continue
            if "/" not in clean_rel and clean_rel.lower().endswith(".md"):
                zf.writestr(clean_rel, cf.content.encode("utf-8"))
                written_paths.add(clean_rel)
                continue
            zip_rel = clean_rel if clean_rel.startswith("system/") else f"system/{clean_rel}"
            if zip_rel in written_paths:
                continue
            payload = cf.content.encode("utf-8")
            zf.writestr(zip_rel, payload)
            written_paths.add(zip_rel)
            digest = hashlib.sha256(payload).hexdigest()
            mode = _safe_mode(cf.mode)
            sha_lines.append(f"{digest}  {zip_rel}")
            customize_lines.append(
                f'[ -e "$MODPATH/"{safe_shell_arg(zip_rel)} ] && set_perm "$MODPATH/"{safe_shell_arg(zip_rel)} 0 0 {mode} {safe_shell_arg(cf.selinux_context)}'
            )
            manifest_entries.append(
                {
                    "path": zip_rel,
                    "action": "companion_synthesized",
                    "sha256": digest,
                    "selinux": cf.selinux_context,
                }
            )

        if replace_dirs:
            customize_lines.insert(1, 'REPLACE="\n' + "\n".join(replace_dirs) + '\n"')

        if extra_prop_lines:
            zf.writestr("system.prop", "\n".join(extra_prop_lines) + "\n")
        zf.writestr("customize.sh", "\n".join(customize_lines) + "\n")
        zf.writestr("sepolicy.rule", "\n".join(sepolicy_lines) + "\n")
        _write_exec(zf, "post-fs-data.sh", "#!/system/bin/sh\nMODDIR=${0%/*}\nexit 0\n")
        zf.writestr("SHA256SUMS", "\n".join(sha_lines) + "\n")
        zf.writestr(
            "manifest.json",
            json.dumps({"module_id": safe_id, "offline": True, "entries": manifest_entries}, indent=2),
        )

    return output_zip
