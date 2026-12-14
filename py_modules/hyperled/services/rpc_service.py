"""Standalone HyperHDR JSON-RPC transport service."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Callable


class RpcService:
    """Composed service managing newline-delimited HyperHDR JSON-RPC calls."""

    def __init__(
        self,
        *,
        get_host: Callable[[], str],
        get_port: Callable[[], int],
        get_secret: Callable[[], str] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._get_host = get_host
        self._get_port = get_port
        self._get_secret = get_secret or (lambda: "")
        self.logger = logger or logging.getLogger("hyperled")

    @property
    def endpoint(self) -> tuple[str, int]:
        return (str(self._get_host() or "127.0.0.1"), int(self._get_port() or 19444))

    async def send_command(
        self,
        payload: dict[str, Any],
        *,
        timeout: float = 3.0,
        authenticate: bool = True,
    ) -> dict[str, Any]:
        """Send a single JSON-RPC command and return the decoded response dict."""
        host, port = self.endpoint
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        try:
            secret = self._get_secret() if authenticate else ""
            if secret:
                auth_msg = json.dumps({"command": "authorize", "subcommand": "login", "token": secret}) + "\n"
                writer.write(auth_msg.encode("utf-8"))
                await writer.drain()
                auth_raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
                if not auth_raw:
                    raise ConnectionError("HyperHDR closed connection during auth")
                auth_resp = json.loads(auth_raw.decode("utf-8", errors="replace"))
                if not auth_resp.get("success", False):
                    raise PermissionError(f"HyperHDR RPC auth failed: {auth_resp.get('error', 'unknown')}")

            req_line = (json.dumps(payload) + "\n").encode("utf-8")
            writer.write(req_line)
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not raw:
                raise ConnectionError("Empty response from HyperHDR JSON-RPC")
            resp = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(resp, dict):
                raise ValueError("Non-object JSON-RPC response")
            return resp
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def ping(self, *, timeout: float = 1.5) -> bool:
        """Return True if HyperHDR JSON-RPC answers a lightweight sysinfo query."""
        try:
            resp = await self.send_command({"command": "sysinfo"}, timeout=timeout, authenticate=False)
            return bool(resp.get("success", False))
        except Exception:
            return False
