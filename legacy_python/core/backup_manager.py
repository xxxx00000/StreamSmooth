"""Persistent snapshot backup and operation log manager."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any


def default_data_dir() -> Path:
    """Return the default per-user data directory for StreamSmooth."""
    local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local_app_data) / "StreamSmooth"


class BackupManager:
    """Thread-safe JSON snapshot store and operation logger.

    Snapshots follow a first-write-wins policy so repeated optimization toggles
    never overwrite the original pre-StreamSmooth system value.
    """

    MAX_LOGS = 500

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else default_data_dir()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.backup_file = self.base_dir / "backup_state.json"
        self.log_file = self.base_dir / "operations.log"
        self._lock = threading.RLock()

    def _read_backups(self) -> dict[str, Any]:
        if not self.backup_file.exists():
            return {}
        try:
            data = json.loads(self.backup_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _write_backups(self, data: dict[str, Any]) -> None:
        tmp = self.backup_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.backup_file)

    def save_original(self, key: str, value: Any) -> bool:
        """Persist original value for key if not already saved. Returns True if newly saved."""
        with self._lock:
            data = self._read_backups()
            if key in data:
                return False
            data[key] = {
                "value": value,
                "saved_at": datetime.now().isoformat(timespec="seconds"),
            }
            self._write_backups(data)
            return True

    def get_original(self, key: str) -> Any:
        """Return the raw original value for key, or None if not present."""
        with self._lock:
            entry = self._read_backups().get(key)
            if isinstance(entry, dict) and "value" in entry:
                return entry["value"]
            return None

    def has_backup(self, key: str) -> bool:
        """Return whether key currently has a saved snapshot."""
        with self._lock:
            return key in self._read_backups()

    def get_all_backups(self) -> dict[str, Any]:
        """Return a copy of all saved backup entries."""
        with self._lock:
            return self._read_backups()

    def clear_backup(self, key: str | None = None) -> None:
        """Remove a specific backup key, or clear all backups when key is None."""
        with self._lock:
            if key is None:
                if self.backup_file.exists():
                    self.backup_file.unlink()
                return
            data = self._read_backups()
            if key in data:
                del data[key]
                self._write_backups(data)

    def log(self, level: str, action: str, detail: str) -> dict[str, str]:
        """Append a structured log entry and trim log file if it exceeds MAX_LOGS."""
        entry = {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "level": level.upper(),
            "action": action,
            "detail": detail,
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            lines: list[str] = []
            if self.log_file.exists():
                try:
                    lines = self.log_file.read_text(encoding="utf-8").splitlines()
                except OSError:
                    lines = []
            lines.append(line)
            if len(lines) > self.MAX_LOGS:
                lines = lines[-self.MAX_LOGS :]
            self.log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return entry

    def get_logs(self, limit: int = 100) -> list[dict[str, str]]:
        """Return the most recent log entries (newest first)."""
        with self._lock:
            if not self.log_file.exists():
                return []
            try:
                lines = self.log_file.read_text(encoding="utf-8").splitlines()
            except OSError:
                return []
            result: list[dict[str, str]] = []
            for raw in reversed(lines[-max(1, limit) :]):
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        result.append(parsed)
                except json.JSONDecodeError:
                    continue
            return result
