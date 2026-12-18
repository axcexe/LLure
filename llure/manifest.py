"""The manifest: the defender's private record of every deployed canary.

It contains the decoy secrets, each canary's listener paths and wording, and
the deployment's phrase pools, so it must never be committed or deployed next
to the canaries themselves. ``.gitignore`` excludes ``*.manifest.json``.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

VERSION = 2


class Manifest:
    def __init__(self, path: str | os.PathLike | None = None):
        self.path = Path(path) if path else None
        self.canaries: list[dict] = []
        self.pools: dict | None = None  # the deployment's private phrase pools
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.canaries = data.get("canaries", [])
            self.pools = data.get("pools")

    def add(self, record: dict) -> None:
        with self._lock:
            self.canaries.append(record)

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps({"version": VERSION, "pools": self.pools, "canaries": self.canaries}, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def by_id(self, canary_id: str) -> dict | None:
        return next((c for c in self.canaries if c["id"] == canary_id), None)

    def by_token_in(self, text: str) -> dict | None:
        """Return the canary whose decoy secret appears anywhere in ``text``."""
        if not text:
            return None
        for c in self.canaries:
            for tok in c.get("tokens", []):
                if tok and len(tok) >= 8 and tok in text:
                    return c
        return None
