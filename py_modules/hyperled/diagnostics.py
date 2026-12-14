"""Thin mixin facade delegating to :class:`hyperled.services.DiagnosticsService`."""

from __future__ import annotations

import asyncio

from .services.diagnostics_service import (
    BACKUP_SCHEMA_VERSION,
    DiagnosticsService,
    redact_log_text,
    redact_sensitive_dict,
)

__all__ = [
    "BACKUP_SCHEMA_VERSION",
    "DiagnosticsBackupMixin",
    "DiagnosticsService",
    "redact_log_text",
    "redact_sensitive_dict",
]


class DiagnosticsBackupMixin:
    """Mixin delegating debug bundle and backup/restore RPCs to ``self.diagnostics_service``."""

    async def export_debug_bundle(self) -> dict:
        return await self.diagnostics_service.export_debug_bundle()

    async def export_backup_bundle(self) -> dict:
        backup = await asyncio.to_thread(self.diagnostics_service.export_backup_sync)
        return {"ok": True, "backup": backup}

    async def import_backup_bundle(self, payload: dict) -> dict:
        try:
            res = await asyncio.to_thread(self.diagnostics_service.import_backup_sync, payload)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        await self._emit_status_update(force=True)
        return res
