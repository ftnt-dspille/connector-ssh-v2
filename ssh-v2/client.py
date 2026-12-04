# Copyright (C) 2026 Fortinet Inc. -- MIT License
"""SSH session and command engine.

What this fixes compared with the stock SSH connector 2.1.3 (each measured on a live agent):
- The connect timeout and the command run time are separate. 2.1.3 used its one Timeout as the channel read
  timeout, so any command quiet for more than 10 s failed with an empty error.
- stdout and stderr are drained together, so neither pipe can fill and stall the command.
- Arguments are quoted (shlex.quote) before they reach the remote shell. 2.1.3 sent record values straight into
  the shell: "host1; id" ran id.
- No pty unless asked, so output keeps its own line endings.
- The sudo password goes to sudo on stdin, never on the command line.
- Only the connect phase is retried (refused, banner timeouts from a busy sshd's MaxStartups). A command that
  started is never re-run.
"""

from __future__ import annotations

import base64
import hashlib
import io
import shlex
import socket
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Optional

import paramiko
from connectors.core.connector import ConnectorError, get_logger

from .config import AUTH_KEY, HOSTKEY_PIN, SshConfig

logger = get_logger("ssh-v2")

CONNECT_ATTEMPTS = 3
CONNECT_BACKOFF = (0.5, 1.5)
POLL_SECONDS = 0.05
SUDO_PREFIX = "sudo -S -p '' -- "


def fingerprint(key: paramiko.PKey) -> str:
    """OpenSSH-style SHA256 fingerprint, as `ssh-keygen -lf` prints it."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _load_private_key(text: str, passphrase: str) -> paramiko.PKey:
    errors = []
    for kind in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return kind.from_private_key(io.StringIO(text), password=passphrase or None)
        except paramiko.PasswordRequiredException as err:
            raise ConnectorError("The private key is encrypted: set Key Passphrase") from err
        except (paramiko.SSHException, ValueError) as err:
            errors.append(f"{kind.__name__}: {err}")
    raise ConnectorError("Private Key could not be read as an Ed25519, ECDSA or RSA key (" + "; ".join(errors) + ")")


class _PinnedPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected: str) -> None:
        self.expected = expected

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        got = fingerprint(key)
        if got != self.expected:
            raise ConnectorError(
                f"Host key mismatch for {hostname}: the server presented {got}, the configuration pins "
                f"{self.expected}. Check the host, or update Host Key Fingerprint if the key really changed."
            )


def _is_transient(err: BaseException) -> bool:
    if isinstance(err, (ConnectionRefusedError, ConnectionResetError, socket.timeout, EOFError)):
        return True
    text = str(err)
    return isinstance(err, paramiko.SSHException) and (
        "Error reading SSH protocol banner" in text or "No existing session" in text
    )


@contextmanager
def session(cfg: SshConfig) -> Iterator[paramiko.SSHClient]:
    """An authenticated SSHClient; connect errors become ConnectorErrors that say what failed."""
    pkey = _load_private_key(cfg.private_key, cfg.key_passphrase) if cfg.auth_type == AUTH_KEY else None
    last: Optional[BaseException] = None
    client: Optional[paramiko.SSHClient] = None
    for attempt in range(CONNECT_ATTEMPTS):
        client = paramiko.SSHClient()
        if cfg.host_key_policy == HOSTKEY_PIN:
            client.set_missing_host_key_policy(_PinnedPolicy(cfg.host_key_fingerprint))
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                cfg.host,
                port=cfg.port,
                username=cfg.username,
                password=cfg.password if cfg.auth_type != AUTH_KEY else None,
                pkey=pkey,
                timeout=cfg.connect_timeout,
                banner_timeout=cfg.connect_timeout,
                auth_timeout=cfg.connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            break
        except ConnectorError:
            client.close()
            raise
        except paramiko.AuthenticationException as err:
            client.close()
            raise ConnectorError(f"Authentication failed for {cfg.username}@{cfg.host}:{cfg.port}: {err}") from err
        except (OSError, EOFError, paramiko.SSHException) as err:
            client.close()
            last = err
            if attempt + 1 < CONNECT_ATTEMPTS and _is_transient(err):
                delay = CONNECT_BACKOFF[min(attempt, len(CONNECT_BACKOFF) - 1)]
                logger.warning("ssh-v2: connect to %s:%s failed (%s), retrying in %ss", cfg.host, cfg.port, err, delay)
                time.sleep(delay)
                continue
            raise ConnectorError(
                f"Could not connect to {cfg.host}:{cfg.port} within {cfg.connect_timeout}s "
                f"({type(err).__name__}: {err or 'no detail'})"
            ) from err
    else:  # pragma: no cover - the loop always breaks or raises
        raise ConnectorError(f"Could not connect to {cfg.host}:{cfg.port}: {last}")
    assert client is not None
    try:
        yield client
    finally:
        client.close()


def build_command(command: str, arguments: Sequence[str] = ()) -> str:
    """The command as typed, followed by each argument shell-quoted. Record values belong in `arguments`."""
    command = (command or "").strip()
    if not command:
        raise ConnectorError("Command is required")
    return " ".join([command, *(shlex.quote(str(a)) for a in arguments)])


@dataclass
class CommandResult:
    exit_code: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    duration_ms: int

    def as_output(self, host: str) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "duration_ms": self.duration_ms,
            "host": host,
        }


def run(
    client: paramiko.SSHClient,
    command: str,
    *,
    timeout: int,
    stdin_data: Optional[bytes] = None,
    use_pty: bool = False,
    max_output_bytes: int = 1024 * 1024,
) -> CommandResult:
    """Run one command; drain stdout and stderr together until exit or `timeout` seconds."""
    transport = client.get_transport()
    if transport is None or not transport.is_active():
        raise ConnectorError("SSH session closed before the command started")
    channel = transport.open_session()
    out, err = bytearray(), bytearray()
    truncated = False
    started = time.monotonic()
    try:
        if use_pty:
            channel.get_pty()
        channel.exec_command(command)
        if stdin_data:
            channel.sendall(stdin_data)
        channel.shutdown_write()
        deadline = started + timeout
        while True:
            busy = False
            while channel.recv_ready():
                chunk = channel.recv(65536)
                busy = True
                truncated = _append(out, chunk, max_output_bytes) or truncated
            while channel.recv_stderr_ready():
                chunk = channel.recv_stderr(65536)
                busy = True
                truncated = _append(err, chunk, max_output_bytes) or truncated
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() >= deadline:
                return CommandResult(
                    None, _text(out), _text(err), True, truncated, int((time.monotonic() - started) * 1000)
                )
            if not busy:
                time.sleep(POLL_SECONDS)
        code = channel.recv_exit_status()
        return CommandResult(code, _text(out), _text(err), False, truncated, int((time.monotonic() - started) * 1000))
    finally:
        channel.close()


def with_sudo(command: str, password: str) -> tuple[str, Optional[bytes]]:
    """Wrap for sudo. The password (if any) goes on stdin; sudo -S reads it from there."""
    wrapped = SUDO_PREFIX + "sh -c " + shlex.quote(command)
    return wrapped, (password + "\n").encode() if password else None


def _append(buf: bytearray, chunk: bytes, cap: int) -> bool:
    """Append up to `cap` bytes in total; True when something was dropped."""
    room = cap - len(buf)
    if room > 0:
        buf += chunk[:room]
    return len(chunk) > max(room, 0)


def _text(data: bytearray) -> str:
    return bytes(data).decode("utf-8", errors="replace")
