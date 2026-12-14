"""Unified Web UI authentication, one-time launch tickets, and CSRF/Origin protection.

Implements the local and LAN security boundary owned by ``hyperled_core``:
- **One-time launch tickets** (``/auth?ticket=<hex>``) minted by ``main.py`` or
  ``hyperled-tray`` over the local ``0600`` runtime socket/file, exchanged for an
  ``HttpOnly; SameSite=Strict`` session cookie with zero passwords to type.
- **6-digit PIN pairing** for couch/phone LAN access when bound to ``0.0.0.0``.
- **Strict Host / Origin validation** and ``POST`` + ``application/json``
  enforcement on ``/api/*`` mutations to block DNS-rebinding and browser CSRF.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import time
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any


SESSION_COOKIE_NAME = "hyperled_session"
TICKET_TTL_S = 120.0
SESSION_TTL_S = 30 * 24 * 3600.0
PIN_TTL_S = 300.0
PIN_MAX_FAILURES_PER_IP = 5
PIN_MAX_FAILURES_GLOBAL = 15
PIN_LOCKOUT_WINDOW_S = 300.0


class WebAuthManager:
    """Ticket, session-cookie, and rate-limited 6-digit PIN authenticator."""

    def __init__(
        self,
        *,
        require_auth_on_loopback: bool = True,
        persist_path: Path | None = None,
    ):
        self.require_auth_on_loopback = bool(require_auth_on_loopback)
        self._tickets: dict[str, float] = {}
        self._sessions: dict[str, float] = {}
        # Persistent hashed sessions: sha256_hex -> unix epoch expiry
        self._persisted_hashes: dict[str, float] = {}
        self._persist_path: Path | None = None
        self._active_pin: str | None = None
        self._pin_expires_at: float = 0.0
        self._pin_failures_by_ip: dict[str, list[float]] = {}
        self._pin_failures_global: list[float] = []
        self._pin_consecutive_failures: int = 0
        if persist_path is not None:
            self.set_persist_path(persist_path)

    def set_persist_path(self, path: Path | None) -> None:
        """Configure optional 0600 JSON file storing SHA-256 hashes of long-lived sessions."""
        self._persist_path = Path(path) if path is not None else None
        if self._persist_path is not None:
            self._load_persisted_sessions()

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _load_persisted_sessions(self) -> None:
        if self._persist_path is None or not self._persist_path.is_file():
            return
        try:
            raw = json.loads(self._persist_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                now_wall = time.time()
                self._persisted_hashes = {
                    str(k): float(v)
                    for k, v in raw.items()
                    if isinstance(k, str) and len(k) == 64 and isinstance(v, (int, float)) and float(v) > now_wall
                }
        except Exception:
            pass

    def _save_persisted_sessions(self) -> None:
        if self._persist_path is None:
            return
        now_wall = time.time()
        clean = {k: v for k, v in self._persisted_hashes.items() if v > now_wall}
        self._persisted_hashes = clean
        tmp = self._persist_path.with_suffix(".tmp")
        try:
            self._persist_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(clean, fh, indent=2)
            os.replace(tmp, self._persist_path)
        except Exception:
            tmp.unlink(missing_ok=True)

    def _prune(self, now: float | None = None) -> None:
        ts = now if now is not None else time.monotonic()
        expired_tickets = [k for k, exp in self._tickets.items() if exp <= ts]
        for k in expired_tickets:
            self._tickets.pop(k, None)
        expired_sessions = [k for k, exp in self._sessions.items() if exp <= ts]
        for k in expired_sessions:
            self._sessions.pop(k, None)
        if self._active_pin and self._pin_expires_at <= ts:
            self._active_pin = None
        cutoff = ts - PIN_LOCKOUT_WINDOW_S
        self._pin_failures_global = [t for t in self._pin_failures_global if t > cutoff]
        for ip in list(self._pin_failures_by_ip.keys()):
            recent = [t for t in self._pin_failures_by_ip[ip] if t > cutoff]
            if recent:
                self._pin_failures_by_ip[ip] = recent
            else:
                self._pin_failures_by_ip.pop(ip, None)

    def mint_ticket(self, ttl_s: float = TICKET_TTL_S) -> str:
        """Create a single-use launch ticket valid for ``ttl_s`` seconds."""
        now = time.monotonic()
        self._prune(now)
        ticket = secrets.token_urlsafe(24)
        self._tickets[ticket] = now + max(5.0, float(ttl_s))
        return ticket

    def redeem_ticket(self, ticket: str) -> str | None:
        """Consume a valid launch ticket and return a fresh session token, or ``None``."""
        clean = str(ticket or "").strip()
        if not clean:
            return None
        now = time.monotonic()
        self._prune(now)
        for stored in list(self._tickets.keys()):
            if hmac.compare_digest(stored, clean):
                self._tickets.pop(stored, None)
                return self.mint_session()
        return None

    def mint_session(self, ttl_s: float = SESSION_TTL_S, *, persist: bool = False) -> str:
        now = time.monotonic()
        self._prune(now)
        ttl = max(60.0, float(ttl_s))
        token = secrets.token_hex(32)
        self._sessions[token] = now + ttl
        if persist and self._persist_path is not None:
            self._persisted_hashes[self._hash_token(token)] = time.time() + ttl
            self._save_persisted_sessions()
        return token

    def mint_pairing_pin(self, ttl_s: float = PIN_TTL_S) -> str:
        """Generate a 6-digit pairing PIN valid for ``ttl_s`` seconds."""
        now = time.monotonic()
        self._prune(now)
        self._active_pin = f"{secrets.randbelow(1_000_000):06d}"
        self._pin_expires_at = now + max(30.0, float(ttl_s))
        self._pin_consecutive_failures = 0
        return self._active_pin

    def get_active_pin(self) -> str | None:
        """Return the currently active 6-digit pairing PIN, or ``None`` if unset/expired."""
        self._prune()
        return self._active_pin

    def is_pin_rate_limited(self, client_ip: str = "local") -> bool:
        """Return True if ``client_ip`` or global PIN attempts exceeded the lockout threshold."""
        now = time.monotonic()
        self._prune(now)
        if len(self._pin_failures_global) >= PIN_MAX_FAILURES_GLOBAL:
            return True
        ip_key = str(client_ip or "local")
        return len(self._pin_failures_by_ip.get(ip_key, ())) >= PIN_MAX_FAILURES_PER_IP

    def redeem_pairing_pin(
        self,
        pin: str,
        *,
        client_ip: str = "local",
        persist: bool = True,
    ) -> str | None:
        clean = str(pin or "").strip()
        now = time.monotonic()
        self._prune(now)
        if self.is_pin_rate_limited(client_ip):
            return None
        if not self._active_pin or not clean:
            return None
        if hmac.compare_digest(self._active_pin, clean):
            self._active_pin = None
            self._pin_consecutive_failures = 0
            return self.mint_session(persist=persist)
        ip_key = str(client_ip or "local")
        self._pin_failures_by_ip.setdefault(ip_key, []).append(now)
        self._pin_failures_global.append(now)
        self._pin_consecutive_failures += 1
        if self._pin_consecutive_failures >= PIN_MAX_FAILURES_PER_IP:
            # Invalidate the active PIN after repeated failures to defeat brute-force
            self._active_pin = None
            self._pin_consecutive_failures = 0
        return None

    def is_session_valid(self, token: str | None) -> bool:
        clean = str(token or "").strip()
        if not clean:
            return False
        now = time.monotonic()
        self._prune(now)
        for stored in self._sessions:
            if hmac.compare_digest(stored, clean):
                return True
        if self._persisted_hashes:
            now_wall = time.time()
            digest = self._hash_token(clean)
            for stored_hash, exp_wall in list(self._persisted_hashes.items()):
                if exp_wall <= now_wall:
                    self._persisted_hashes.pop(stored_hash, None)
                    continue
                if hmac.compare_digest(stored_hash, digest):
                    return True
        return False

    def extract_session_from_headers(self, headers: dict[str, str]) -> str | None:
        auth_hdr = headers.get("authorization", "").strip()
        if auth_hdr.lower().startswith("bearer "):
            cand = auth_hdr[7:].strip()
            if cand:
                return cand
        raw_cookie = headers.get("cookie", "")
        if not raw_cookie:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        return morsel.value.strip() if morsel and morsel.value else None

    def is_request_authorized(self, headers: dict[str, str], peer_ip: str = "127.0.0.1") -> bool:
        if not self.require_auth_on_loopback and peer_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return True
        tok = self.extract_session_from_headers(headers)
        return self.is_session_valid(tok)

    @staticmethod
    def build_session_cookie_header(session_token: str, max_age_s: int = int(SESSION_TTL_S)) -> str:
        return (
            f"{SESSION_COOKIE_NAME}={session_token}; Path=/; Max-Age={int(max_age_s)}; "
            "HttpOnly; SameSite=Strict"
        )


def _split_host_port(raw_host: str) -> tuple[str, int | None]:
    """Split an HTTP Host header into (hostname, optional_port)."""
    h = raw_host.strip().lower()
    if not h:
        return "", None
    if h.startswith("["):
        end = h.find("]")
        if end < 0:
            return "", None
        host_part = h[1:end]
        rest = h[end + 1:]
        if not rest:
            return host_part, None
        if rest.startswith(":") and rest[1:].isdigit():
            return host_part, int(rest[1:])
        return "", None
    if ":" in h:
        host_part, port_part = h.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
        return "", None
    return h, None


def _is_allowed_lan_host(hostname: str, extra_hosts: tuple[str, ...] = ()) -> bool:
    """Allow loopback, RFC1918/ULA/link-local literal IPs, local hostname, and *.local mDNS."""
    clean = hostname.strip().lower()
    if not clean:
        return False
    if clean in ("localhost", "127.0.0.1", "::1"):
        return True
    for extra in extra_hosts:
        if clean == extra.strip().lower():
            return True
    try:
        ip = ipaddress.ip_address(clean)
        return bool(ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        pass
    try:
        local_name = socket.gethostname().strip().lower()
        if local_name and (clean == local_name or clean == f"{local_name}.local"):
            return True
    except Exception:
        pass
    if clean.endswith(".local") and len(clean) > 6 and "/" not in clean and ".." not in clean:
        return True
    return False


def validate_http_host_and_origin(
    headers: dict[str, str],
    *,
    allowed_port: int,
    allow_lan_hosts: bool = False,
    extra_hosts: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Validate ``Host`` and ``Origin`` headers against DNS-rebinding and cross-site requests."""
    raw_host = headers.get("host", "").strip().lower()
    if not raw_host:
        return False, "Missing Host header"

    allowed_loopback = {
        f"127.0.0.1:{allowed_port}",
        f"localhost:{allowed_port}",
        f"[::1]:{allowed_port}",
        "127.0.0.1",
        "localhost",
        "[::1]",
    }
    for h in extra_hosts:
        clean_h = h.strip().lower()
        if clean_h:
            allowed_loopback.add(clean_h)
            allowed_loopback.add(f"{clean_h}:{allowed_port}")

    if not allow_lan_hosts:
        if raw_host not in allowed_loopback:
            return False, f"Disallowed Host header: {raw_host}"
    else:
        host_name, host_port = _split_host_port(raw_host)
        if not host_name or (host_port is not None and host_port != int(allowed_port)):
            return False, f"Disallowed Host header: {raw_host}"
        if raw_host not in allowed_loopback and not _is_allowed_lan_host(host_name, extra_hosts):
            return False, f"Disallowed LAN Host header: {raw_host}"

    origin = headers.get("origin", "").strip().lower()
    if origin:
        if origin == "null":
            return False, "Disallowed null Origin"
        stripped = origin
        for scheme in ("http://", "https://"):
            if stripped.startswith(scheme):
                stripped = stripped[len(scheme):]
                break
        stripped = stripped.split("/", 1)[0]
        if not allow_lan_hosts and stripped not in allowed_loopback:
            return False, f"Disallowed Origin header: {origin}"
        if allow_lan_hosts and stripped != raw_host:
            return False, f"Origin {origin} does not match Host {raw_host}"

    return True, ""
