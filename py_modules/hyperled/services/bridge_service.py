"""Standalone ``hyperled-bridge`` CLI builder and status service."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class BridgeService:
    """Composed service encapsulating ``hyperled-bridge`` CLI construction and state."""

    def __init__(
        self,
        *,
        bridge_path: Path,
        platform_mode: str = "desktop",
    ) -> None:
        self.bridge_path = Path(bridge_path)
        self.platform_mode = str(platform_mode or "desktop").strip().lower()

    def build_command(
        self,
        config: dict[str, Any],
        *,
        socket_path: str = "",
        kms_capable: bool = False,
        focus_app_id: str = "",
        capture_width: int | None = None,
        capture_height: int | None = None,
    ) -> list[str]:
        """Build the ``hyperled-bridge`` argv list for the active platform and config."""
        width = int(capture_width or config.get("width", 128) or 128)
        height = int(capture_height or config.get("height", 72) or 72)
        fps = int(config.get("fps", 30) or 30)
        tcp_startup = int(config.get("tcp_startup_timeout", 2000) or 2000)
        tcp_runtime = int(config.get("tcp_runtime_timeout", 500) or 500)

        args: list[str] = [
            str(self.bridge_path),
            "-w", str(width),
            "-h", str(height),
            "-f", str(fps),
            "-t", str(tcp_startup),
            "-T", str(tcp_runtime),
        ]

        # Omit -N in unprivileged desktop mode so Wayland xdg-desktop-portal fallback works.
        if self.platform_mode != "desktop" or kms_capable:
            args.append("-N")

        kms_monitor = str(config.get("kms_monitor", "auto") or "auto").strip()
        if kms_monitor and kms_monitor != "auto":
            args.extend(["-m", kms_monitor])

        hdr_mode = "passthrough" if bool(config.get("auto_hdr", True)) else "off"
        args.extend(["-H", hdr_mode])

        if focus_app_id and focus_app_id.isdigit() and bool(config.get("exclude_steam_overlay", True)):
            args.extend(["-a", focus_app_id])

        conn_type = str(config.get("connection_type", "socket") or "socket").strip().lower()
        if conn_type == "tcp":
            host = str(config.get("host", "127.0.0.1") or "127.0.0.1")
            port = int(config.get("port", 19400) or 19400)
            args.extend(["-s", host, "-p", str(port)])
        else:
            sock = socket_path or str(config.get("socket_path", "/tmp/hyperhdr-domain") or "/tmp/hyperhdr-domain")
            args.extend(["-u", sock])

        return args
