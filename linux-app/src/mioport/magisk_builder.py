from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from .file_synthesizer import CompanionFile
from .models import CrossAnalysisItem, PortAction
from .security import assert_safe_relative_path, safe_shell_arg


def build_magisk_module(
    module_id: str,
    module_name: str,
    author: str,
    analysis: list[CrossAnalysisItem],
    output_zip: Path,
    companion_files: list[CompanionFile] | None = None,
) -> Path:
    """Create a flashable offline Magisk module ZIP with companion files and SHA256SUMS."""
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in module_id)

    module_prop = (
        f"id={safe_id}\n"
        f"name={module_name}\n"
        f"version=v1.1.0\n"
        f"versionCode=110\n"
        f"author={author}\n"
        f"description=Portage atomique offline genere par MioPort Studio\n"
    )

    customize_lines = [
        "SKIPUNZIP=0",
        "ui_print \"- Installation du module MioPort Studio\"",
        "set_perm_recursive \"$MODPATH/system\" 0 0 0755 0644",
    ]
    sepolicy_lines = ["# Regles generees par MioPort Studio"]
    manifest_entries = []
    sha_lines = []
    written_paths: set[str] = set()

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("module.prop", module_prop)

        for item in analysis:
            if item.action in (
                PortAction.SKIP_IDENTICAL,
                PortAction.STRIP_OAT,
                PortAction.CONFLICT_VENDOR,
            ):
                continue
            if item.source_path is None or not item.source_path.is_file():
                continue

            clean_rel = assert_safe_relative_path(item.dependency.relative_path)
            zip_rel = clean_rel if clean_rel.startswith("system/") else f"system/{clean_rel}"

            data = item.source_path.read_bytes()
            zf.writestr(zip_rel, data)
            written_paths.add(zip_rel)
            sha_lines.append(f"{item.dependency.sha256}  {zip_rel}")

            mode = item.dependency.fs_config.mode if item.dependency.fs_config else "0644"
            uid = item.dependency.fs_config.uid if item.dependency.fs_config else 0
            gid = item.dependency.fs_config.gid if item.dependency.fs_config else 0
            ctx = item.dependency.selinux_context or "u:object_r:system_file:s0"
            customize_lines.append(
                f"[ -e \"$MODPATH/\"{safe_shell_arg(zip_rel)} ] && set_perm \"$MODPATH/\"{safe_shell_arg(zip_rel)} {uid} {gid} {mode} {safe_shell_arg(ctx)}"
            )
            manifest_entries.append(
                {
                    "path": zip_rel,
                    "action": item.action.value,
                    "sha256": item.dependency.sha256,
                    "selinux": ctx,
                }
            )

        # Include synthesized or custom companion helper files
        extra_prop_lines: list[str] = []
        for cf in companion_files or []:
            clean_rel = assert_safe_relative_path(cf.relative_path)
            if clean_rel == "sepolicy.rule":
                sepolicy_lines.append(cf.content.strip())
                continue
            if clean_rel == "system.prop":
                extra_prop_lines.append(cf.content.strip())
                continue
            zip_rel = clean_rel if clean_rel.startswith("system/") else f"system/{clean_rel}"
            if zip_rel in written_paths:
                continue
            payload = cf.content.encode("utf-8")
            zf.writestr(zip_rel, payload)
            written_paths.add(zip_rel)
            digest = hashlib.sha256(payload).hexdigest()
            sha_lines.append(f"{digest}  {zip_rel}")
            customize_lines.append(
                f"[ -e \"$MODPATH/\"{safe_shell_arg(zip_rel)} ] && set_perm \"$MODPATH/\"{safe_shell_arg(zip_rel)} 0 0 {cf.mode} {safe_shell_arg(cf.selinux_context)}"
            )
            manifest_entries.append(
                {
                    "path": zip_rel,
                    "action": "companion_synthesized",
                    "sha256": digest,
                    "selinux": cf.selinux_context,
                }
            )

        if extra_prop_lines:
            zf.writestr("system.prop", "\n".join(extra_prop_lines) + "\n")
        zf.writestr("customize.sh", "\n".join(customize_lines) + "\n")
        zf.writestr("sepolicy.rule", "\n".join(sepolicy_lines) + "\n")
        zf.writestr("post-fs-data.sh", "#!/system/bin/sh\nMODDIR=${0%/*}\nexit 0\n")
        zf.writestr("SHA256SUMS", "\n".join(sha_lines) + "\n")
        zf.writestr(
            "manifest.json",
            json.dumps({"module_id": safe_id, "offline": True, "entries": manifest_entries}, indent=2),
        )

    return output_zip
