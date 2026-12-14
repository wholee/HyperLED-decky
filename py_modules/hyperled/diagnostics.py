"""Redacted Debug Bundle export and Config/Profile Backup & Restore for HyperLED."""

from __future__ import annotations

import asyncio
import datetime as _dt
import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(secret|token|password|passwd|pin|cookie|auth|apikey|api_key)", re.IGNORECASE
)
_LOG_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(HYPERLED_RPC_SECRET\s*[=:]\s*)([^\s\"'&;]+)", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(hyperled_session\s*=\s*)([^\s;\"']+)", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"([?&]ticket=)([^&\s\"']+)", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(Bearer\s+)([A-Za-z0-9._~+/=-]+)", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r'("token"\s*:\s*")([^"]+)(")', re.IGNORECASE), r"\1[REDACTED]\3"),
)
_SAFE_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

BACKUP_SCHEMA_VERSION = 1


def redact_sensitive_dict(data: Any) -> Any:
    """Recursively redact sensitive keys from a JSON-serializable structure."""
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            if _SENSITIVE_KEY_RE.search(str(k)):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_sensitive_dict(v)
        return out
    if isinstance(data, list):
        return [redact_sensitive_dict(item) for item in data]
    return data


def redact_log_text(text: str) -> str:
    """Strip secrets, session cookies, and auth tickets from log lines."""
    redacted = text
    for pattern, repl in _LOG_REDACT_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


class DiagnosticsBackupMixin:
    """Mixin providing redacted Debug Bundle export and Config/Profile Backup & Restore."""

    def _read_bridge_getcap(self) -> str:
        bridge = getattr(self, "bridge", None)
        if not isinstance(bridge, Path) or not bridge.exists():
            return "missing"
        getcap_bin = (
            shutil.which("getcap")
            or ("/usr/sbin/getcap" if Path("/usr/sbin/getcap").is_file() else None)
            or ("/usr/bin/getcap" if Path("/usr/bin/getcap").is_file() else None)
        )
        if not getcap_bin:
            return "getcap-unavailable"
        try:
            res = subprocess.run(
                [getcap_bin, str(bridge)],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            return (res.stdout or res.stderr or "").strip() or "none"
        except Exception as e:
            return f"error: {e}"

    def _read_recent_log_tail(self, max_lines: int = 150) -> list[str]:
        candidates: list[Path] = []
        home_logs = self.user_home / "homebrew" / "logs" / "HyperLED"
        if home_logs.is_dir():
            candidates.extend(home_logs.glob("*.log"))
        runtime_logs = self.runtime_dir / "logs"
        if runtime_logs.is_dir():
            candidates.extend(runtime_logs.glob("*.log"))
        if not candidates:
            return []
        latest = max(candidates, key=lambda p: p.stat().st_mtime)
        try:
            raw_lines = latest.read_text(encoding="utf-8", errors="replace").splitlines()
            tail = raw_lines[-max_lines:]
            return [redact_log_text(line) for line in tail]
        except OSError:
            return []

    async def export_debug_bundle(self) -> dict:
        """RPC/Web UI: build a redacted diagnostic bundle for bug reports."""
        hw_info = await asyncio.to_thread(self._get_cached_hardware_info)
        getcap_out = await asyncio.to_thread(self._read_bridge_getcap)
        monitors = await asyncio.to_thread(self._list_sysfs_drm_monitors)
        log_tail = await asyncio.to_thread(self._read_recent_log_tail, 150)

        try:
            bridge_status = await self.get_bridge_status()
        except Exception:
            bridge_status = {}
        try:
            hyperhdr_running = bool(await self.status_running())
        except Exception:
            hyperhdr_running = False
        try:
            profile_state = await self.get_profile_state()
        except Exception:
            profile_state = {}

        saved_profiles = sorted(
            p.stem for p in self.games_dir.glob("*.json") if p.is_file()
        )

        bundle = {
            "schema_version": 1,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "hyperled": {
                "version": self.host.version,
                "platform_mode": self.host.platform_mode,
                "platform_version": self.host.platform_version,
                "is_root": self._is_root_plugin(),
                "has_kms_cap": self._has_bridge_kms_capability(),
                "hyperhdr_running": hyperhdr_running,
            },
            "system": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "python": sys.version.split()[0],
                "hardware": redact_sensitive_dict(hw_info),
            },
            "bridge": {
                "getcap": getcap_out,
                "drm_monitors": monitors,
                "status": redact_sensitive_dict(bridge_status),
            },
            "settings": redact_sensitive_dict(dict(self.config)),
            "profiles": {
                "state": redact_sensitive_dict(profile_state),
                "saved_ids": saved_profiles,
            },
            "recent_logs": log_tail,
        }
        return {"ok": True, "bundle": bundle}

    def _export_backup_sync(self) -> dict:
        profiles: dict[str, Any] = {}
        if self.games_dir.is_dir():
            for path in sorted(self.games_dir.glob("*.json")):
                if not path.is_file():
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        profiles[path.stem] = data
                except Exception:
                    continue
        return {
            "schema_version": BACKUP_SCHEMA_VERSION,
            "exported_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "hyperled_version": self.host.version,
            "platform_mode": self.host.platform_mode,
            "settings": dict(self.config),
            "profiles": profiles,
        }

    async def export_backup_bundle(self) -> dict:
        """RPC/Web UI: export settings.json and all saved profiles as a portable JSON bundle."""
        backup = await asyncio.to_thread(self._export_backup_sync)
        return {"ok": True, "backup": backup}

    def _import_backup_sync(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("Backup payload must be a JSON object")
        # Support either raw backup dict or {"backup": {...}} wrapper
        src = payload.get("backup") if isinstance(payload.get("backup"), dict) else payload
        schema_ver = src.get("schema_version")
        if schema_ver != BACKUP_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported backup schema_version {schema_ver!r} (expected {BACKUP_SCHEMA_VERSION})"
            )

        imported_settings = False
        raw_settings = src.get("settings")
        if isinstance(raw_settings, dict):
            merged = dict(self.config)
            merged.update(raw_settings)
            validated = self._validate_config(merged)
            self.config = validated
            self._save_config()
            self._apply_log_level()
            imported_settings = True

        imported_profiles = 0
        skipped_profiles: list[str] = []
        raw_profiles = src.get("profiles")
        if isinstance(raw_profiles, dict):
            self.games_dir.mkdir(parents=True, exist_ok=True)
            for raw_id, prof_data in raw_profiles.items():
                pid = str(raw_id or "").strip()
                if (
                    not pid
                    or ".." in pid
                    or "/" in pid
                    or "\\" in pid
                    or not _SAFE_PROFILE_ID_RE.match(pid)
                    or not isinstance(prof_data, dict)
                ):
                    skipped_profiles.append(str(raw_id))
                    continue
                target = self.games_dir / f"{pid}.json"
                target.write_text(
                    json.dumps(prof_data, indent=2) + "\n", encoding="utf-8"
                )
                self._chown_to_user(target)
                imported_profiles += 1

        return {
            "ok": True,
            "imported_settings": imported_settings,
            "imported_profiles": imported_profiles,
            "skipped_profiles": skipped_profiles,
        }

    async def import_backup_bundle(self, payload: dict) -> dict:
        """RPC/Web UI: restore settings.json and saved profiles from an exported JSON bundle."""
        try:
            res = await asyncio.to_thread(self._import_backup_sync, payload)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        await self._emit_status_update(force=True)
        return res
