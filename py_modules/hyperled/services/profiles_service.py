"""Standalone Profile Storage & Resolution service for HyperLED."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Callable

from ..constants import APP_ID_SAFE_RE

_BATOCERA_SYS_SAFE_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def sanitize_batocera_system_id(system: str) -> str:
    """Normalize a Batocera/EmulationStation system name (e.g. ``msx2+`` -> ``msx2plus``)."""
    clean = str(system or "").strip().lower().replace("+", "plus")
    clean = _BATOCERA_SYS_SAFE_RE.sub("_", clean).strip("_")
    return clean[:32] or "unknown"


def build_batocera_profile_ids(system: str, rom_name: str = "") -> tuple[str, str]:
    """Return ``(rom_profile_id, system_profile_id)`` safe for ``games/<id>.json``."""
    sys_clean = sanitize_batocera_system_id(system)
    sys_id = f"batocera-sys-{sys_clean}"[:64]
    if rom_name:
        digest = hashlib.sha1(rom_name.strip().encode("utf-8")).hexdigest()[:8]
        rom_id = f"batocera-rom-{sys_clean[:24]}-{digest}"[:64]
    else:
        rom_id = ""
    return rom_id, sys_id


class ProfilesService:
    """Composed service encapsulating atomic profile JSON storage and resolution."""

    def __init__(
        self,
        *,
        games_dir: Path,
        chown_fn: Callable[[Path], None] | None = None,
    ) -> None:
        self.games_dir = Path(games_dir)
        self._chown_fn = chown_fn

    @staticmethod
    def validate_profile_id(app_id: str) -> str:
        clean = str(app_id or "").strip()
        if not clean or not APP_ID_SAFE_RE.match(clean):
            raise ValueError(f"Invalid profile id: {app_id!r}")
        return clean

    def profile_path(self, app_id: str) -> Path:
        clean = self.validate_profile_id(app_id)
        return self.games_dir / f"{clean}.json"

    def exists(self, app_id: str) -> bool:
        try:
            return self.profile_path(app_id).is_file()
        except ValueError:
            return False

    def read_profile(self, app_id: str) -> dict[str, Any] | None:
        path = self.profile_path(app_id)
        if not path.is_file():
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None

    def write_profile(self, app_id: str, payload: dict[str, Any]) -> Path:
        path = self.profile_path(app_id)
        self.games_dir.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            if self._chown_fn is not None:
                self._chown_fn(tmp)
            os.replace(tmp, path)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        return path

    def delete_profile(self, app_id: str) -> bool:
        clean = self.validate_profile_id(app_id)
        if clean == "default":
            raise ValueError("Cannot delete default profile")
        path = self.profile_path(clean)
        if path.is_file():
            path.unlink()
            return True
        return False

    def list_profile_ids(self) -> list[str]:
        if not self.games_dir.is_dir():
            return []
        out: list[str] = []
        for entry in sorted(self.games_dir.glob("*.json")):
            if APP_ID_SAFE_RE.match(entry.stem):
                out.append(entry.stem)
        return out

    def resolve_batocera_profile(self, system: str, rom_name: str = "") -> tuple[str, str]:
        """Resolve ``(profile_id, scope)`` using ROM -> System -> Global fallback."""
        rom_id, sys_id = build_batocera_profile_ids(system, rom_name)
        if rom_id and self.exists(rom_id):
            return rom_id, "game"
        if sys_id and self.exists(sys_id):
            return sys_id, "system"
        return "default", "global"
