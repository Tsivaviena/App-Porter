from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from .models import FileContextEntry, FsConfigEntry, MioProject

KNOWN_PARTITIONS = [
    "system",
    "system_ext",
    "product",
    "vendor",
    "odm",
    "system_dlkm",
    "vendor_dlkm",
    "odm_dlkm",
    "my_product",
    "my_stock",
    "my_heytap",
    "my_region",
    "my_engineering",
    "my_bigball",
    "my_carrier",
    "my_manifest",
    "mi_ext",
]


def parse_fs_config(text: str) -> dict[str, FsConfigEntry]:
    entries: dict[str, FsConfigEntry] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        rel_path = parts[0].lstrip("/")
        try:
            uid = int(parts[1])
            gid = int(parts[2])
        except ValueError:
            continue
        mode = parts[3]
        capabilities = parts[4] if len(parts) >= 5 else None
        entries[rel_path] = FsConfigEntry(
            path=rel_path,
            uid=uid,
            gid=gid,
            mode=mode,
            capabilities=capabilities,
        )
    return entries


def lookup_fs_config(fs_config: dict[str, FsConfigEntry], rel_path: str) -> Optional[FsConfigEntry]:
    """Resolve fs_config entry across direct and SAR (system/system/...) keys."""
    clean = rel_path.lstrip("/")
    if clean in fs_config:
        return fs_config[clean]
    if clean.startswith("system/"):
        sar_key = f"system/{clean}"
        if sar_key in fs_config:
            return fs_config[sar_key]
    return None


def parse_file_contexts(text: str) -> list[FileContextEntry]:
    entries: list[FileContextEntry] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        entries.append(FileContextEntry(pattern=parts[0], context=parts[-1]))
    return entries


_COMPILED_CTX_CACHE: dict[int, list[tuple[re.Pattern[str], str]]] = {}


def _get_compiled_contexts(file_contexts: list[FileContextEntry]) -> list[tuple[re.Pattern[str], str]]:
    key = id(file_contexts)
    cached = _COMPILED_CTX_CACHE.get(key)
    if cached is not None and len(cached) <= len(file_contexts):
        if len(cached) == len(file_contexts) or not file_contexts:
            return cached
    compiled: list[tuple[re.Pattern[str], str]] = []
    for entry in reversed(file_contexts):
        try:
            compiled.append((re.compile(entry.pattern), entry.context))
        except re.error:
            continue
    if len(_COMPILED_CTX_CACHE) > 16:
        _COMPILED_CTX_CACHE.clear()
    _COMPILED_CTX_CACHE[key] = compiled
    return compiled


def resolve_selinux_context(
    rel_path: str, file_contexts: list[FileContextEntry]
) -> str:
    candidate = "/" + rel_path.lstrip("/")
    for rx, context in _get_compiled_contexts(file_contexts):
        if rx.fullmatch(candidate):
            return context
    if candidate.startswith(("/vendor/", "/odm/")):
        return "u:object_r:vendor_file:s0"
    if "/etc/permissions/" in candidate or "/etc/sysconfig/" in candidate:
        return "u:object_r:system_file:s0"
    return "u:object_r:system_file:s0"


def load_mio_project(root: Path) -> MioProject:
    root = root.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Projet MIO Kitchen introuvable: {root}")

    partitions: list[str] = []
    for part in KNOWN_PARTITIONS:
        part_dir = root / part
        if part_dir.is_dir():
            partitions.append(part)

    config_dir = root / "config"
    fs_config: dict[str, FsConfigEntry] = {}
    file_contexts: list[FileContextEntry] = []
    parts_info: dict[str, str] = {}

    if config_dir.is_dir():
        for cfg in sorted(config_dir.glob("*_fs_config")):
            if cfg.is_file() and not cfg.is_symlink():
                fs_config.update(parse_fs_config(cfg.read_text(encoding="utf-8", errors="replace")))
        for ctx in sorted(config_dir.glob("*_file_contexts")):
            if ctx.is_file() and not ctx.is_symlink():
                file_contexts.extend(
                    parse_file_contexts(ctx.read_text(encoding="utf-8", errors="replace"))
                )
        parts_info_file = config_dir / "parts_info"
        if parts_info_file.is_file() and not parts_info_file.is_symlink():
            try:
                loaded = json.loads(parts_info_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    parts_info = {str(k): str(v) for k, v in loaded.items()}
            except json.JSONDecodeError:
                pass

    return MioProject(
        root=root,
        name=root.name,
        partitions=partitions,
        fs_config=fs_config,
        file_contexts=file_contexts,
        parts_info=parts_info,
    )


def normalize_partition_root(project: MioProject, partition: str) -> Path:
    """Handle SAR layouts where MIO Kitchen stores system at system/system/."""
    base = project.root / partition
    if partition == "system" and (base / "system" / "build.prop").is_file():
        return base / "system"
    if not base.is_dir():
        sar_nested = project.root / "system" / "system" / partition
        if sar_nested.is_dir():
            return sar_nested
        sys_nested = project.root / "system" / partition
        if sys_nested.is_dir():
            return sys_nested
    return base


def merge_fs_config_lines(
    existing: dict[str, FsConfigEntry], additions: list[FsConfigEntry]
) -> str:
    merged = dict(existing)
    for item in additions:
        merged[item.path.lstrip("/")] = item
    lines = []
    for key in sorted(merged.keys()):
        e = merged[key]
        if e.capabilities:
            lines.append(f"{e.path} {e.uid} {e.gid} {e.mode} {e.capabilities}")
        else:
            lines.append(f"{e.path} {e.uid} {e.gid} {e.mode}")
    return "\n".join(lines) + "\n"


def format_file_context_addition(
    existing: list[FileContextEntry], additions: list[FileContextEntry]
) -> str:
    seen = {(e.pattern, e.context) for e in existing}
    lines = [f"{e.pattern} {e.context}" for e in existing]
    for item in additions:
        if (item.pattern, item.context) not in seen:
            lines.append(f"{item.pattern} {item.context}")
            seen.add((item.pattern, item.context))
    return "\n".join(lines) + "\n"
