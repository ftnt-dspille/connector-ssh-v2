# Copyright (C) 2026 Fortinet Inc. -- MIT License
"""SSH v2 operations. Each takes (config, params) as FortiSOAR passes them and returns the step's output dict."""

from __future__ import annotations

import json
import os
import posixpath
import shlex
import stat
import uuid
from collections.abc import Callable
from typing import Any, Optional

from connectors.core.connector import ConnectorError, get_logger

from .client import CommandResult, build_command, fingerprint, run, session, with_sudo
from .config import SshConfig, optional_int, to_bool, to_int

logger = get_logger("ssh-v2")

DEFAULT_MAX_OUTPUT_KB = 1024
INTERPRETERS = {"bash": "bash -s --", "sh": "sh -s --", "python3": "python3 -", "powershell": "pwsh -Command -"}


# --------------------------------------------------------------------------- #
# Parameter helpers
# --------------------------------------------------------------------------- #


def parse_arguments(value: Any) -> list[str]:
    """Arguments as a list, a JSON list, or text with one argument per line. Empty lines are dropped."""
    if value in (None, ""):
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    text = str(value)
    if text.lstrip().startswith("["):
        try:
            parsed = json.loads(text)
        except ValueError as err:
            raise ConnectorError(f"Arguments looks like a JSON list but does not parse: {err}") from err
        if not isinstance(parsed, list):
            raise ConnectorError("Arguments JSON must be a list")
        return [str(v) for v in parsed]
    return [line for line in text.splitlines() if line != ""]


def parse_exit_codes(value: Any) -> Optional[set[int]]:
    """'0' (default), '0,1', [0, 1] or '*' (any). None means any exit code is accepted."""
    if value in (None, ""):
        return {0}
    if isinstance(value, int):
        return {value}
    items = value if isinstance(value, (list, tuple)) else str(value).replace(";", ",").split(",")
    codes: set[int] = set()
    for item in items:
        item = str(item).strip()
        if item == "*":
            return None
        if item:
            try:
                codes.add(int(item))
            except ValueError as err:
                raise ConnectorError(f"Allowed Exit Codes: {item!r} is not a number (use '*' for any)") from err
    return codes or {0}


def _finish(cfg: SshConfig, result: CommandResult, allowed: Optional[set[int]], timeout: int) -> dict[str, Any]:
    output = result.as_output(cfg.host)
    if result.timed_out:
        raise ConnectorError(
            f"Command did not finish within {timeout}s on {cfg.host} (raise Command Timeout if it needs longer). "
            f"Output so far: {_tail(result.stdout)}{' | stderr: ' + _tail(result.stderr) if result.stderr else ''}"
        )
    if allowed is not None and result.exit_code not in allowed:
        raise ConnectorError(
            f"Command exited with {result.exit_code} on {cfg.host} (allowed: {sorted(allowed)}). "
            f"stderr: {_tail(result.stderr) or '(empty)'}"
        )
    return output


def _tail(text: str, n: int = 500) -> str:
    text = text.strip()
    return text if len(text) <= n else "..." + text[-n:]


def _execute(cfg: SshConfig, params: dict[str, Any], command: str, script: Optional[bytes] = None) -> dict[str, Any]:
    timeout = optional_int(params.get("command_timeout"), "Command Timeout") or cfg.command_timeout
    max_bytes = to_int(params.get("max_output_kb"), "Max Output (KB)", DEFAULT_MAX_OUTPUT_KB, 1, 64 * 1024) * 1024
    allowed = parse_exit_codes(params.get("allowed_exit_codes"))
    stdin_data = script
    if to_bool(params.get("use_sudo")):
        if script is not None:
            raise ConnectorError("Run as sudo is not supported together with a script on stdin")
        command, stdin_data = with_sudo(command, cfg.sudo_password)
    with session(cfg) as client:
        result = run(
            client,
            command,
            timeout=timeout,
            stdin_data=stdin_data,
            use_pty=to_bool(params.get("use_pty")),
            max_output_bytes=max_bytes,
        )
    return _finish(cfg, result, allowed, timeout)


# --------------------------------------------------------------------------- #
# Operations
# --------------------------------------------------------------------------- #


def run_command(config: Any, params: dict[str, Any]) -> dict[str, Any]:
    cfg = SshConfig.from_dict(config)
    command = build_command(params.get("command") or params.get("cmd") or "", parse_arguments(params.get("arguments")))
    return _execute(cfg, params, command)


def run_script(config: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Send the script on stdin to an interpreter: nothing is written to the target's disk."""
    cfg = SshConfig.from_dict(config)
    script = str(params.get("script") or "")
    if not script.strip():
        raise ConnectorError("Script is required")
    interpreter = str(params.get("interpreter") or "bash").strip()
    base = INTERPRETERS.get(interpreter) or interpreter
    command = build_command(base, parse_arguments(params.get("arguments")))
    return _execute(cfg, params, command, script=script.encode())


def check_health(config: Any) -> bool:
    health(config)
    return True


def health(config: Any) -> dict[str, Any]:
    cfg = SshConfig.from_dict(config)
    with session(cfg) as client:
        transport = client.get_transport()
        key = transport.get_remote_server_key() if transport else None
        result = run(client, "true", timeout=cfg.connect_timeout)
    if result.timed_out or result.exit_code != 0:
        raise ConnectorError(f"Signed in to {cfg.host}, but a test command did not run (exit {result.exit_code})")
    return {"host": cfg.host, "host_key_fingerprint": fingerprint(key) if key else None}


def get_host_key(config: Any, params: dict[str, Any]) -> dict[str, Any]:
    """The server's host key fingerprint, to copy into Host Key Fingerprint."""
    return health(config)


# --------------------------------------------------------------------------- #
# Files (SFTP)
# --------------------------------------------------------------------------- #


def _runtime() -> tuple[Callable[..., Any], Callable[..., Any], str]:
    try:
        from connectors.cyops_utilities.builtins import download_file_from_cyops, upload_file_to_cyops
        from django.conf import settings
    except ImportError as err:
        raise ConnectorError("FortiSOAR runtime helpers unavailable; cannot move files") from err
    return download_file_from_cyops, upload_file_to_cyops, getattr(settings, "TMP_FILE_ROOT", None) or "/tmp/"


def _local_file(ref: Any) -> tuple[str, str]:
    """Resolve an attachment IRI, file IRI or attachment record to (local path, file name)."""
    if isinstance(ref, dict):
        file_obj = ref.get("file")
        ref = ref.get("@id") or (file_obj.get("@id") if isinstance(file_obj, dict) else file_obj)
    if not isinstance(ref, str) or not ref.strip():
        raise ConnectorError("File: give an attachment IRI, a file IRI or an attachment record")
    iri = ref.strip()
    download_file_from_cyops, _, tmp_root = _runtime()
    if "/attachments/" in iri:
        from connectors.cyops_utilities.crudhub import make_cyops_request

        record = make_cyops_request(iri, "GET") or {}
        file_obj = record.get("file") if isinstance(record, dict) else None
        file_iri = file_obj.get("@id") if isinstance(file_obj, dict) else None
        if not file_iri:
            raise ConnectorError(f"Attachment {ref} has no file")
        iri = str(file_iri)
    info = download_file_from_cyops(iri) or {}
    raw = info.get("cyops_file_path") or info.get("file_path") or ""
    name = info.get("filename") or os.path.basename(raw)
    path = raw if os.path.isabs(raw) else os.path.join(tmp_root, raw)
    if not raw or not os.path.exists(path):
        raise ConnectorError(f"Downloaded file for {iri} not found on disk")
    return path, name


def upload_file(config: Any, params: dict[str, Any]) -> dict[str, Any]:
    cfg = SshConfig.from_dict(config)
    local, name = _local_file(params.get("file"))
    remote = str(params.get("remote_path") or "").strip()
    if not remote:
        raise ConnectorError("Remote Path is required")
    if remote.endswith("/"):
        remote = posixpath.join(remote, name)
    mode = str(params.get("mode") or "").strip()
    with session(cfg) as client, client.open_sftp() as sftp:
        attrs = sftp.put(local, remote)
        if mode:
            try:
                sftp.chmod(remote, int(mode, 8))
            except ValueError as err:
                raise ConnectorError(f"Mode must be octal like 0644, got {mode!r}") from err
    return {"remote_path": remote, "bytes": attrs.st_size, "host": cfg.host}


def download_file(config: Any, params: dict[str, Any]) -> dict[str, Any]:
    cfg = SshConfig.from_dict(config)
    remote = str(params.get("remote_path") or "").strip()
    if not remote:
        raise ConnectorError("Remote Path is required")
    max_mb = to_int(params.get("max_size_mb"), "Max Size (MB)", 100, 1, 10240)
    _, upload_file_to_cyops, tmp_root = _runtime()
    name = posixpath.basename(remote.rstrip("/")) or "download.bin"
    staging = os.path.join(tmp_root, f"ssh-v2-{uuid.uuid4().hex}")
    try:
        with session(cfg) as client, client.open_sftp() as sftp:
            try:
                size = sftp.stat(remote).st_size or 0
            except OSError as err:
                raise ConnectorError(f"{remote} not found on {cfg.host}: {err}") from err
            if size > max_mb * 1024 * 1024:
                raise ConnectorError(f"{remote} is {size} bytes, over Max Size ({max_mb} MB)")
            sftp.get(remote, staging)
        attachment = upload_file_to_cyops(
            file_path=staging,
            filename=name,
            create_attachment=True,
            name=str(params.get("attachment_name") or name),
            description=f"Downloaded from {cfg.host}:{remote} by SSH v2",
        )
        return {"filename": name, "bytes": os.path.getsize(staging), "attachment": attachment, "host": cfg.host}
    finally:
        try:
            os.unlink(staging)
        except OSError:
            pass


def list_directory(config: Any, params: dict[str, Any]) -> dict[str, Any]:
    cfg = SshConfig.from_dict(config)
    path = str(params.get("path") or ".").strip()
    with session(cfg) as client, client.open_sftp() as sftp:
        try:
            entries = sftp.listdir_attr(path)
        except OSError as err:
            raise ConnectorError(f"Cannot list {path} on {cfg.host}: {err}") from err
    items = []
    for e in sorted(entries, key=lambda x: x.filename):
        kind = "dir" if stat.S_ISDIR(e.st_mode or 0) else "link" if stat.S_ISLNK(e.st_mode or 0) else "file"
        items.append({"name": e.filename, "type": kind, "size": e.st_size, "mode": oct((e.st_mode or 0) & 0o7777),
                      "modified": e.st_mtime})
    return {"path": path, "count": len(items), "entries": items, "host": cfg.host}


operations: dict[str, Callable[..., dict[str, Any]]] = {
    "run_command": run_command,
    "run_script": run_script,
    "upload_file": upload_file,
    "download_file": download_file,
    "list_directory": list_directory,
    "get_host_key": get_host_key,
}

__all__ = ["operations", "check_health", "parse_arguments", "parse_exit_codes", "shlex"]
