"""Standalone Hardware & Capability detection service for HyperLED."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from ..capabilities import ensure_bridge_kms_capability, has_bridge_kms_capability
from ..hardware import detect_hardware_info


class HardwareService:
    """Composed service encapsulating hardware DMI/DRM detection and bridge capability checks."""

    def __init__(self, *, bridge_path: Path, logger: logging.Logger | None = None) -> None:
        self.bridge_path = Path(bridge_path)
        self.logger = logger or logging.getLogger("hyperled")
        self._cached_info: dict | None = None

    def refresh(self) -> dict:
        self._cached_info = detect_hardware_info()
        return self._cached_info

    def get_cached(self) -> dict:
        if self._cached_info is None:
            return self.refresh()
        return self._cached_info

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def has_kms_capability(self) -> bool:
        return has_bridge_kms_capability(self.bridge_path)

    def ensure_kms_capability(self) -> None:
        ensure_bridge_kms_capability(self.bridge_path, logger=self.logger)

    def is_desktop_capture_supported(self) -> bool:
        return self.is_root() or self.has_kms_capability()

    def get_desktop_capture_info(self) -> dict:
        is_root = self.is_root()
        has_kms_cap = self.has_kms_capability()
        hw_info = self.refresh()
        return {
            "supported": bool(is_root or has_kms_cap),
            "is_root": bool(is_root),
            "has_kms_cap": bool(has_kms_cap),
            "has_internal_panel": bool(hw_info.get("has_internal_panel", True)),
            "form_factor": str(hw_info.get("form_factor", "handheld")),
        }
