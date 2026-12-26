from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .file_synthesizer import CompanionFile
from .mio_sync import format_file_context_addition, merge_fs_config_lines, normalize_partition_root
from .models import CrossAnalysisItem, FileContextEntry, FsConfigEntry, MioProject, PortAction
from .security import assert_safe_relative_path, atomic_write_text, safe_join, safe_shell_arg, sha256_file


def inject_into_target(
    target: MioProject,
    analysis: list[CrossAnalysisItem],
    backup_dir: Path,
    companion_files: list[CompanionFile] | None = None,
) -> dict:
    """Atomically inject ported & synthesized companion files into target MIO Kitchen project."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    tx_backup = backup_dir / f"backup-{timestamp}"
    tx_backup.mkdir(parents=True, exist_ok=True)

    journal: list[dict] = []
    fs_additions: list[FsConfigEntry] = []
    ctx_additions: list[FileContextEntry] = []

    for item in analysis:
        if item.action in (
            PortAction.SKIP_IDENTICAL,
            PortAction.STRIP_OAT,
            PortAction.CONFLICT_VENDOR,
        ):
            continue
        if item.source_path is None or not item.source_path.is_file():
            continue

        rel_inside = item.dependency.relative_path.split("/", 1)[1]
        part_root = normalize_partition_root(target, item.dependency.partition)
        dest = safe_join(part_root, rel_inside)

        existed = dest.is_file()
        prev_sha = sha256_file(dest) if existed else None
        if existed:
            bkp_dest = safe_join(tx_backup, item.dependency.relative_path)
            bkp_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, bkp_dest)

        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_file = dest.with_suffix(dest.suffix + ".mioport.tmp")
        shutil.copy2(item.source_path, tmp_file)
        tmp_file.replace(dest)

        if item.dependency.fs_config:
            fs_additions.append(item.dependency.fs_config)
        if item.dependency.selinux_context:
            ctx_additions.append(
                FileContextEntry(
                    pattern="/" + item.dependency.relative_path.replace(".", r"\."),
                    context=item.dependency.selinux_context,
                )
            )

        journal.append(
            {
                "path": item.dependency.relative_path,
                "existed": existed,
                "previous_sha256": prev_sha,
                "new_sha256": item.dependency.sha256,
                "action": item.action.value,
            }
        )

    # Inject synthesized or custom companion helper files
    for cf in companion_files or []:
        clean_rel = assert_safe_relative_path(cf.relative_path)
        if clean_rel in ("sepolicy.rule", "system.prop"):
            dest_rel = f"config/mioport_{clean_rel}"
            dest = safe_join(target.root, dest_rel)
        else:
            part = clean_rel.split("/", 1)[0]
            rel_inside = clean_rel.split("/", 1)[1] if "/" in clean_rel else clean_rel
            part_root = normalize_partition_root(target, part)
            dest = safe_join(part_root, rel_inside)
            dest_rel = clean_rel

        existed = dest.is_file()
        prev_sha = sha256_file(dest) if existed else None
        if existed:
            bkp_dest = safe_join(tx_backup, dest_rel)
            bkp_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, bkp_dest)

        data = cf.content.encode("utf-8")
        atomic_write_text(dest, cf.content, mode=int(cf.mode, 8))
        new_sha = hashlib.sha256(data).hexdigest()

        fs_additions.append(FsConfigEntry(path=dest_rel, uid=0, gid=0, mode=cf.mode))
        ctx_additions.append(
            FileContextEntry(pattern="/" + dest_rel.replace(".", r"\."), context=cf.selinux_context)
        )
        journal.append(
            {
                "path": dest_rel,
                "existed": existed,
                "previous_sha256": prev_sha,
                "new_sha256": new_sha,
                "action": "companion_synthesized",
            }
        )

    config_dir = target.root / "config"
    if config_dir.is_dir() and fs_additions:
        atomic_write_text(
            config_dir / "mioport_merged_fs_config",
            merge_fs_config_lines(target.fs_config, fs_additions),
        )
    if config_dir.is_dir() and ctx_additions:
        atomic_write_text(
            config_dir / "mioport_merged_file_contexts",
            format_file_context_addition(target.file_contexts, ctx_additions),
        )

    manifest = {
        "timestamp": timestamp,
        "offline": True,
        "target_root": str(target.root),
        "backup_dir": str(tx_backup),
        "changes": journal,
    }
    manifest_path = tx_backup / "rollback_manifest.json"
    atomic_write_text(manifest_path, json.dumps(manifest, indent=2))

    rollback_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"echo \"Rollback vers l'etat anterieur ({timestamp})\"",
    ]
    for entry in journal:
        if entry["path"].startswith("config/"):
            dest_str = str(safe_join(target.root, entry["path"]))
        else:
            rel_inside = entry["path"].split("/", 1)[1]
            part = entry["path"].split("/", 1)[0]
            dest_str = str(safe_join(normalize_partition_root(target, part), rel_inside))
        if entry["existed"]:
            src_str = str(safe_join(tx_backup, entry["path"]))
            rollback_lines.append(f"cp -p {safe_shell_arg(src_str)} {safe_shell_arg(dest_str)}")
        else:
            rollback_lines.append(f"rm -f {safe_shell_arg(dest_str)}")
    atomic_write_text(tx_backup / "rollback.sh", "\n".join(rollback_lines) + "\n", mode=0o755)
    return manifest
