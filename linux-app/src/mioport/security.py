from __future__ import annotations

import hashlib
import os
import shlex
import tempfile
from pathlib import Path, PurePosixPath


class SecurityError(ValueError):
    """Raised when a path, symlink, or archive member violates containment."""


def assert_safe_relative_path(raw_path: str) -> str:
    """Validate and normalize a POSIX relative path against traversal attacks."""
    if not raw_path or "\x00" in raw_path:
        raise SecurityError(f"Chemin vide ou octet nul detecte: {raw_path!r}")

    normalized = raw_path.replace("\\", "/").lstrip("/")
    if normalized.startswith("~"):
        raise SecurityError(f"Expansion tilde interdite: {raw_path!r}")

    parts = PurePosixPath(normalized).parts
    if not parts:
        raise SecurityError(f"Chemin invalide: {raw_path!r}")

    for part in parts:
        if part in ("..", ""):
            raise SecurityError(f"Traversee de repertoire detectee: {raw_path!r}")

    return "/".join(parts)


def safe_join(root: Path, relative_path: str) -> Path:
    """Join root and a validated relative path while preventing symlink escapes."""
    clean_rel = assert_safe_relative_path(relative_path)
    root_resolved = root.resolve()
    candidate = (root_resolved / clean_rel).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise SecurityError(
            f"Evasion hors du projet detectee: {relative_path!r} -> {candidate}"
        ) from exc
    return candidate


def safe_shell_arg(value: str) -> str:
    """Strictly POSIX-quote a string before embedding it in generated shell scripts."""
    if "\x00" in value:
        raise SecurityError("Octet nul interdit dans un argument shell")
    return shlex.quote(value)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_bytes(target: Path, data: bytes, mode: int = 0o644) -> None:
    """Write bytes via temp file + fsync + os.replace to prevent partial writes."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".mioport-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def atomic_write_text(target: Path, text: str, mode: int = 0o644) -> None:
    atomic_write_bytes(target, text.encode("utf-8"), mode=mode)
