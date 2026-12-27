from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .file_synthesizer import CompanionFile
from .mio_sync import format_file_context_addition, merge_fs_config_lines, normalize_partition_root
from .models import CrossAnalysisItem, FileContextEntry, FsConfigEntry, MioProject, PortAction
from .security import (
    SecurityError,
    assert_safe_relative_path,
    atomic_write_bytes,
    atomic_write_text,
    safe_join,
    safe_shell_arg,
    sha256_file,
)

_OCTAL_MODE_RE = re.compile(r"^[0-7]{3,4}$")


def _safe_mode_int(mode: str | None) -> int:
    if mode and _OCTAL_MODE_RE.match(mode):
        return int(mode, 8)
    return 0o644


def inject_into_target(
    target: MioProject,
    analysis: list[CrossAnalysisItem],
    backup_dir: Path,
    companion_files: list[CompanionFile] | None = None,
) -> dict:
    """Atomically inject ported, surgically merged & companion files into target MIO Kitchen project with full rollback."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    tx_backup = backup_dir / f"backup-{timestamp}"
    tx_backup.mkdir(parents=True, exist_ok=True)

    journal: list[dict] = []
    fs_additions: list[FsConfigEntry] = []
    ctx_additions: list[FileContextEntry] = []

    def _backup_and_record(dest: Path, rel_path: str, new_sha: str, action: str) -> None:
        if dest.is_symlink():
            raise SecurityError(f"Refus d'ecrire sur un symlink dans la cible: {rel_path}")
        existed = dest.is_file()
        prev_sha = sha256_file(dest) if existed else None
        if existed:
            bkp_dest = safe_join(tx_backup, rel_path)
            bkp_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, bkp_dest)
        journal.append(
            {
                "path": rel_path,
                "existed": existed,
                "previous_sha256": prev_sha,
                "new_sha256": new_sha,
                "action": action,
            }
        )

    for item in analysis:
        if item.action in (
            PortAction.SKIP_IDENTICAL,
            PortAction.STRIP_OAT,
            PortAction.CONFLICT_VENDOR,
            PortAction.MANUAL_REVIEW,
        ):
            continue

        rel_inside = item.dependency.relative_path.split("/", 1)[1]
        part_root = normalize_partition_root(target, item.dependency.partition)
        dest = safe_join(part_root, rel_inside)

        if item.action == PortAction.MERGE_XML and item.merged_content is not None:
            payload = item.merged_content.encode("utf-8")
            new_sha = hashlib.sha256(payload).hexdigest()
            mode_str = item.dependency.fs_config.mode if item.dependency.fs_config else "0644"
            _backup_and_record(dest, item.dependency.relative_path, new_sha, "merge_xml")
            atomic_write_bytes(dest, payload, mode=_safe_mode_int(mode_str))
        else:
            if item.source_path is None or not item.source_path.is_file():
                continue
            payload = item.source_path.read_bytes()
            new_sha = hashlib.sha256(payload).hexdigest()
            mode_str = item.dependency.fs_config.mode if item.dependency.fs_config else "0644"
            _backup_and_record(dest, item.dependency.relative_path, new_sha, item.action.value)
            atomic_write_bytes(dest, payload, mode=_safe_mode_int(mode_str))

        if item.dependency.fs_config:
            fs_additions.append(item.dependency.fs_config)
        else:
            fs_additions.append(
                FsConfigEntry(path=item.dependency.relative_path, uid=0, gid=0, mode=mode_str)
            )
        if item.dependency.selinux_context:
            ctx_additions.append(
                FileContextEntry(
                    pattern="/" + item.dependency.relative_path.replace(".", r"\."),
                    context=item.dependency.selinux_context,
                )
            )

    for cf in companion_files or []:
        clean_rel = assert_safe_relative_path(cf.relative_path)
        if clean_rel in ("sepolicy.rule", "system.prop") or ("/" not in clean_rel and clean_rel.lower().endswith(".md")):
            dest_rel = f"config/mioport_{clean_rel}"
            dest = safe_join(target.root, dest_rel)
        else:
            part = clean_rel.split("/", 1)[0]
            rel_inside = clean_rel.split("/", 1)[1] if "/" in clean_rel else clean_rel
            part_root = normalize_partition_root(target, part)
            dest = safe_join(part_root, rel_inside)
            dest_rel = clean_rel

        data = cf.content.encode("utf-8")
        new_sha = hashlib.sha256(data).hexdigest()
        _backup_and_record(dest, dest_rel, new_sha, "companion_synthesized")
        atomic_write_bytes(dest, data, mode=_safe_mode_int(cf.mode))

        fs_additions.append(FsConfigEntry(path=dest_rel, uid=0, gid=0, mode=cf.mode))
        ctx_additions.append(
            FileContextEntry(pattern="/" + dest_rel.replace(".", r"\."), context=cf.selinux_context)
        )

    config_dir = target.root / "config"
    if config_dir.is_dir():
        if fs_additions:
            fs_rel = "config/mioport_merged_fs_config"
            fs_dest = safe_join(target.root, fs_rel)
            fs_payload = merge_fs_config_lines(target.fs_config, fs_additions).encode("utf-8")
            _backup_and_record(fs_dest, fs_rel, hashlib.sha256(fs_payload).hexdigest(), "config_merge")
            atomic_write_bytes(fs_dest, fs_payload, mode=0o644)
        if ctx_additions:
            ctx_rel = "config/mioport_merged_file_contexts"
            ctx_dest = safe_join(target.root, ctx_rel)
            ctx_payload = format_file_context_addition(target.file_contexts, ctx_additions).encode("utf-8")
            _backup_and_record(ctx_dest, ctx_rel, hashlib.sha256(ctx_payload).hexdigest(), "config_merge")
            atomic_write_bytes(ctx_dest, ctx_payload, mode=0o644)

    manifest = {
        "timestamp": timestamp,
        "offline": True,
        "target_root": str(target.root),
        "backup_dir": str(tx_backup),
        "changes": journal,
    }
    atomic_write_text(tx_backup / "rollback_manifest.json", json.dumps(manifest, indent=2))

    rollback_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f'echo "Rollback vers l\'etat anterieur ({timestamp})"',
    ]
    for entry in journal:
        if entry["path"].startswith("config/"):
            dest_str = str(safe_join(target.root, entry["path"]))
        else:
            part, rel_inside = entry["path"].split("/", 1)
            dest_str = str(safe_join(normalize_partition_root(target, part), rel_inside))
        if entry["existed"]:
            src_str = str(safe_join(tx_backup, entry["path"]))
            rollback_lines.append(f"cp -p {safe_shell_arg(src_str)} {safe_shell_arg(dest_str)}")
        else:
            rollback_lines.append(f"rm -f {safe_shell_arg(dest_str)}")
    atomic_write_text(tx_backup / "rollback.sh", "\n".join(rollback_lines) + "\n", mode=0o755)
    return manifest
