# Copyright (C) 2026 Fortinet Inc. -- MIT License
"""The connection configuration FortiSOAR passes to every operation, validated into a typed object.

Plain dataclasses, no pydantic: the agent runtime (7.6.x agent, Python 3.9) ships without pydantic, and this
connector is mostly run on agents.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from connectors.core.connector import ConnectorError

AUTH_PASSWORD = "Password"
AUTH_KEY = "Private Key"
HOSTKEY_ANY = "Accept Any Host Key"
HOSTKEY_PIN = "Pin Host Key Fingerprint"

DEFAULT_PORT = 22
DEFAULT_CONNECT_TIMEOUT = 10
DEFAULT_COMMAND_TIMEOUT = 300
MAX_COMMAND_TIMEOUT = 86400


def to_int(value: Any, name: str, default: int, lo: int = 1, hi: int = 10**9) -> int:
    """Coerce a FortiSOAR field (int, string-y int, '' or None) to an int in [lo, hi]."""
    if value in (None, ""):
        return default
    try:
        number = int(str(value).strip())
    except ValueError as err:
        raise ConnectorError(f"{name} must be a whole number, got {value!r}") from err
    if not lo <= number <= hi:
        raise ConnectorError(f"{name} must be between {lo} and {hi}, got {number}")
    return number


def to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def clean(value: Any) -> str:
    return str(value).strip() if value is not None else ""


@dataclass(frozen=True)
class SshConfig:
    host: str
    port: int
    username: str
    auth_type: str
    password: str
    private_key: str
    key_passphrase: str
    host_key_policy: str
    host_key_fingerprint: str
    connect_timeout: int
    command_timeout: int
    sudo_password: str

    @classmethod
    def from_dict(cls, raw: Any) -> SshConfig:
        if isinstance(raw, SshConfig):
            return raw
        raw = dict(raw or {})
        host = clean(raw.get("host"))
        if not host:
            raise ConnectorError("Host is required")
        username = clean(raw.get("username"))
        if not username:
            raise ConnectorError("Username is required")
        auth_type = clean(raw.get("auth_type")) or (AUTH_KEY if clean(raw.get("private_key")) else AUTH_PASSWORD)
        if auth_type not in (AUTH_PASSWORD, AUTH_KEY):
            raise ConnectorError(f"Authentication Type must be {AUTH_PASSWORD!r} or {AUTH_KEY!r}")
        password = str(raw.get("password") or "")
        private_key = str(raw.get("private_key") or "").strip()
        if auth_type == AUTH_PASSWORD and not password:
            raise ConnectorError("Password is required for Password authentication")
        if auth_type == AUTH_KEY and not private_key:
            raise ConnectorError("Private Key is required for Private Key authentication")
        policy = clean(raw.get("host_key_policy")) or HOSTKEY_ANY
        if policy not in (HOSTKEY_ANY, HOSTKEY_PIN):
            raise ConnectorError(f"Host Key Policy must be {HOSTKEY_ANY!r} or {HOSTKEY_PIN!r}")
        fingerprint = clean(raw.get("host_key_fingerprint"))
        if policy == HOSTKEY_PIN and not fingerprint:
            raise ConnectorError("Host Key Fingerprint is required when the host key is pinned")
        return cls(
            host=host,
            port=to_int(raw.get("port"), "Port", DEFAULT_PORT, 1, 65535),
            username=username,
            auth_type=auth_type,
            password=password,
            private_key=private_key,
            key_passphrase=str(raw.get("key_passphrase") or ""),
            host_key_policy=policy,
            host_key_fingerprint=normalize_fingerprint(fingerprint) if fingerprint else "",
            connect_timeout=to_int(raw.get("connect_timeout"), "Connect Timeout", DEFAULT_CONNECT_TIMEOUT, 1, 300),
            command_timeout=to_int(
                raw.get("command_timeout"), "Command Timeout", DEFAULT_COMMAND_TIMEOUT, 1, MAX_COMMAND_TIMEOUT
            ),
            sudo_password=str(raw.get("sudo_password") or ""),
        )


def normalize_fingerprint(value: str) -> str:
    """Accept 'SHA256:abc...', 'abc...' (base64 SHA256) and return the 'SHA256:...' form without padding."""
    value = value.strip()
    if value.upper().startswith("SHA256:"):
        value = value[7:]
    return "SHA256:" + value.rstrip("=")


def optional_int(value: Any, name: str, lo: int = 1, hi: int = MAX_COMMAND_TIMEOUT) -> Optional[int]:
    if value in (None, "", 0, "0"):
        return None
    return to_int(value, name, 0, lo, hi)
