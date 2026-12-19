"""Persistent user preferences and UI/boot settings manager."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from core.backup_manager import default_data_dir

DEFAULT_SETTINGS: dict[str, Any] = {
    "start_minimized": True,
    "auto_dns_on_boot": True,
    "auto_disable_wlan_scan_on_boot": False,
    "filter_video_ipv6": True,
    "custom_rules": [],
    "theme": "system",
}


class SettingsManager:
    """Thread-safe JSON persistence for StreamSmooth user preferences."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else default_data_dir()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.settings_file = self.base_dir / "settings.json"
        self._lock = threading.RLock()

    def load(self) -> dict[str, Any]:
        """Load persisted settings merged with defaults."""
        with self._lock:
            merged = dict(DEFAULT_SETTINGS)
            if self.settings_file.exists():
                try:
                    raw = json.loads(self.settings_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        for k, v in raw.items():
                            if k in DEFAULT_SETTINGS:
                                merged[k] = v
                except (OSError, json.JSONDecodeError):
                    pass
            if merged.get("theme") not in ("system", "light", "dark"):
                merged["theme"] = DEFAULT_SETTINGS["theme"]
            return merged

    def get(self, key: str, default: Any = None) -> Any:
        return self.load().get(key, default)

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        """Update specific setting keys and persist atomically."""
        with self._lock:
            current = self.load()
            for k, v in patch.items():
                if k in DEFAULT_SETTINGS:
                    current[k] = v
            if current.get("theme") not in ("system", "light", "dark"):
                current["theme"] = DEFAULT_SETTINGS["theme"]
            tmp = self.settings_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.settings_file)
            return current

    def reset(self) -> dict[str, Any]:
        """Reset all settings back to factory defaults."""
        with self._lock:
            defaults = dict(DEFAULT_SETTINGS)
            tmp = self.settings_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(defaults, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.settings_file)
            return defaults
