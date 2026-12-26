"""Tamper-evident audit log: each entry hashes the previous entry."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .policy import Action, Decision


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return "GENESIS"
        last = "GENESIS"
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = json.loads(line)["hash"]
        return last

    def record(self, action: Action, decision: Decision) -> str:
        entry = {
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "tool": action.tool,
            "operation": action.operation,
            "target": action.target,
            "verdict": decision.verdict.value,
            "risk_score": decision.risk_score,
            "reasons": list(decision.reasons),
            "prev_hash": self._last_hash,
        }
        digest = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode("utf-8")
        ).hexdigest()
        entry["hash"] = digest
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        self._last_hash = digest
        return digest

    def verify(self) -> bool:
        prev = "GENESIS"
        if not self.path.exists():
            return True
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry["prev_hash"] != prev:
                return False
            stored = entry.pop("hash")
            digest = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if digest != stored:
                return False
            prev = stored
        return True
