"""Standalone Web UI QR pairing, LAN IP detection, and auth coordinator service."""

from __future__ import annotations

import base64
import socket
from typing import Any

from hyperled_core import WebAuthManager, generate_qr_svg


class WebTrayService:
    """Composed service encapsulating Web UI launch URLs, LAN IP discovery, and QR codes."""

    def __init__(self, *, auth: WebAuthManager) -> None:
        self.auth = auth

    @staticmethod
    def detect_lan_ipv4() -> str:
        """Best-effort LAN IPv4 lookup via kernel routing table (no packets sent)."""
        for target in (("192.0.2.1", 80), ("8.8.8.8", 80), ("1.1.1.1", 80)):
            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.connect(target)
                ip = sock.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
            except OSError:
                pass
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        return ""

    @staticmethod
    def sanitize_fragment(fragment: str) -> str:
        clean = "".join(
            ch for ch in str(fragment or "profile").strip() if ch.isalnum() or ch in ("-", "_")
        )
        return clean or "profile"

    def mint_launch_url(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8095,
        fragment: str = "profile",
        ttl_s: float = 120.0,
    ) -> str:
        ticket = self.auth.mint_ticket(ttl_s=ttl_s)
        clean_frag = self.sanitize_fragment(fragment)
        return f"http://{host}:{int(port)}/auth?ticket={ticket}&tab={clean_frag}#{clean_frag}"

    def build_qr_payload(
        self,
        *,
        port: int,
        lan_enabled: bool,
        lan_ip: str | None = None,
        fragment: str = "led-hardware",
        ttl_s: float = 604800.0,
    ) -> dict[str, Any]:
        resolved_ip = self.detect_lan_ipv4() if lan_ip is None else lan_ip
        active_pin = self.auth.get_active_pin() or self.auth.mint_pairing_pin()
        local_url = self.mint_launch_url(host="127.0.0.1", port=port, fragment=fragment, ttl_s=ttl_s)
        if resolved_ip and lan_enabled:
            lan_url = self.mint_launch_url(host=resolved_ip, port=port, fragment=fragment, ttl_s=ttl_s)
            base_url = f"http://{resolved_ip}:{int(port)}"
        else:
            lan_url = local_url
            base_url = f"http://127.0.0.1:{int(port)}"

        qr_svg = generate_qr_svg(lan_url)
        qr_data_uri = "data:image/svg+xml;base64," + base64.b64encode(
            qr_svg.encode("utf-8")
        ).decode("ascii")

        return {
            "lan_url": lan_url,
            "base_url": base_url,
            "local_url": local_url,
            "lan_ip": resolved_ip,
            "port": int(port),
            "lan_enabled": bool(lan_enabled),
            "pin": active_pin,
            "ticket_ttl_s": int(ttl_s),
            "qr_svg": qr_svg,
            "qr_data_uri": qr_data_uri,
        }
