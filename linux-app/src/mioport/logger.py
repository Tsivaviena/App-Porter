from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .security import atomic_write_text


@dataclass
class LogRecord:
    timestamp: str
    level: str
    phase: str
    message: str
    detail: str = ""


class AuditLogger:
    def __init__(self) -> None:
        self.records: list[LogRecord] = []

    def log(self, level: str, phase: str, message: str, detail: str = "") -> None:
        self.records.append(
            LogRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                level=level.upper(),
                phase=phase,
                message=message,
                detail=detail,
            )
        )

    def export_log(self, out_dir: Path, fmt: str = "log") -> Path:
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        target = out_dir / f"mioport_audit_{stamp}.{fmt}"
        if fmt == "json":
            atomic_write_text(
                target, json.dumps([asdict(r) for r in self.records], indent=2, ensure_ascii=False)
            )
        elif fmt == "md":
            lines = ["# Rapport d'audit MioPort Studio", ""]
            for r in self.records:
                lines.append(f"- `{r.timestamp}` **[{r.level}]** ({r.phase}) {r.message}")
                if r.detail:
                    lines.append(f"  - `{r.detail}`")
            atomic_write_text(target, "\n".join(lines) + "\n")
        else:
            lines = [
                f"{r.timestamp} [{r.level}] [{r.phase}] {r.message}"
                + (f" | {r.detail}" if r.detail else "")
                for r in self.records
            ]
            atomic_write_text(target, "\n".join(lines) + "\n")
        return target
