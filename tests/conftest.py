"""Test fixtures: FortiSOAR runtime stubs, the connector package loaded under an importable name, and a real SSH
server in-process (paramiko server side; commands run through /bin/sh on this machine; SFTP rooted at a temp dir).
"""

from __future__ import annotations

import importlib.util
import logging
import os
import socket
import subprocess
import sys
import threading
import types
from pathlib import Path

import paramiko
import pytest
from paramiko import SFTPAttributes, SFTPHandle, SFTPServer, SFTPServerInterface
from paramiko.sftp import SFTP_OK

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "ssh-v2"
USER, PASSWORD = "tester", "s3cret-test"  # pragma: allowlist secret


def _stubs() -> None:
    if "connectors.core.connector" in sys.modules:
        return
    for name in ("connectors", "connectors.core"):
        mod = types.ModuleType(name)
        mod.__path__ = []  # type: ignore[attr-defined]
        sys.modules[name] = mod
    core = types.ModuleType("connectors.core.connector")

    class ConnectorError(Exception):
        pass

    class Connector:
        pass

    core.ConnectorError = ConnectorError  # type: ignore[attr-defined]
    core.Connector = Connector  # type: ignore[attr-defined]
    core.get_logger = logging.getLogger  # type: ignore[attr-defined]
    sys.modules["connectors.core.connector"] = core


def _load_package():
    _stubs()
    spec = importlib.util.spec_from_file_location("ssh_v2", PKG / "__init__.py", submodule_search_locations=[str(PKG)])
    module = importlib.util.module_from_spec(spec)
    sys.modules["ssh_v2"] = module
    spec.loader.exec_module(module)
    import ssh_v2.connector  # noqa: F401
    import ssh_v2.operations  # noqa: F401

    return sys.modules["ssh_v2"]


_load_package()


# --------------------------------------------------------------------------- #
# In-process SSH server
# --------------------------------------------------------------------------- #


class _Server(paramiko.ServerInterface):
    def __init__(self) -> None:
        self.command: bytes | None = None
        self.event = threading.Event()
        self.pty = False

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == (USER, PASSWORD) else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_SUCCESSFUL if username == USER else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        self.pty = True
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command
        self.event.set()
        return True


def _serve_exec(channel: paramiko.Channel, command: bytes, pty: bool, cwd: str) -> None:
    proc = subprocess.Popen(
        ["/bin/sh", "-c", command.decode()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd,
    )

    def pump_in():
        try:
            while True:
                data = channel.recv(65536)
                if not data:
                    break
                proc.stdin.write(data)
                proc.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def pump(src, send):
        for chunk in iter(lambda: src.read1(65536), b""):
            data = chunk.replace(b"\n", b"\r\n") if pty else chunk
            try:
                send(data)
            except OSError:
                proc.kill()
                return

    threads = [threading.Thread(target=pump_in, daemon=True),
               threading.Thread(target=pump, args=(proc.stdout, channel.sendall), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, channel.sendall_stderr), daemon=True)]
    for t in threads:
        t.start()
    while proc.poll() is None:
        if channel.closed:
            proc.kill()
        threads[1].join(0.05)
    threads[1].join(5)
    threads[2].join(5)
    try:
        channel.send_exit_status(proc.returncode)
        channel.close()
    except OSError:
        pass


class _SftpHandle(SFTPHandle):
    def stat(self):
        return SFTPAttributes.from_stat(os.fstat(self.readfile.fileno() if hasattr(self, "readfile") else
                                                 self.writefile.fileno()))


def _sftp_interface(root: str):
    class Iface(SFTPServerInterface):
        def _real(self, path):
            return os.path.join(root, self.canonicalize(path).lstrip("/"))

        def canonicalize(self, path):
            return os.path.normpath("/" + path.lstrip("/")) if path not in ("", ".") else "/"

        def list_folder(self, path):
            p = self._real(path)
            out = []
            for name in os.listdir(p):
                a = SFTPAttributes.from_stat(os.lstat(os.path.join(p, name)))
                a.filename = name
                out.append(a)
            return out

        def stat(self, path):
            try:
                return SFTPAttributes.from_stat(os.stat(self._real(path)))
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)

        lstat = stat

        def open(self, path, flags, attr):
            p = self._real(path)
            try:
                fd = os.open(p, flags, 0o644)
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)
            mode = "wb" if flags & os.O_WRONLY else "r+b" if flags & os.O_RDWR else "rb"
            fobj = os.fdopen(fd, mode)
            h = _SftpHandle(flags)
            h.filename = p
            if "r" in mode:
                h.readfile = fobj
            if "w" in mode or "+" in mode:
                h.writefile = fobj
            return h

        def chattr(self, path, attr):
            if attr.st_mode is not None:
                os.chmod(self._real(path), attr.st_mode & 0o7777)
            return SFTP_OK

    return Iface


class SshServer:
    def __init__(self, root: str) -> None:
        self.root = root
        self.host_key = paramiko.Ed25519Key.from_private_key_file(_host_key_path())
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.commands: list[str] = []
        self.ptys: list[bool] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        t = paramiko.Transport(conn)
        t.add_server_key(self.host_key)
        t.set_subsystem_handler("sftp", SFTPServer, _sftp_interface(self.root))
        server = _Server()
        try:
            t.start_server(server=server)
        except (paramiko.SSHException, EOFError, OSError):
            return
        while t.is_active() and not self.stop:
            chan = t.accept(1)
            if chan is None:
                continue
            if server.event.wait(2) and server.command is not None:
                self.commands.append(server.command.decode())
                self.ptys.append(server.pty)
                cmd, server.command = server.command, None
                server.event.clear()
                threading.Thread(target=_serve_exec, args=(chan, cmd, server.pty, self.root), daemon=True).start()
                server.pty = False

    def config(self, **extra):
        cfg = {"host": "127.0.0.1", "port": self.port, "username": USER, "auth_type": "Password",
               "password": PASSWORD, "connect_timeout": 5, "command_timeout": 30}
        cfg.update(extra)
        return cfg

    def close(self) -> None:
        self.stop = True
        self.sock.close()


def _host_key_path() -> str:
    path = Path(__file__).resolve().parent / ".host_key"
    if not path.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
    return str(path)


@pytest.fixture()
def server(tmp_path):
    s = SshServer(str(tmp_path))
    yield s
    s.close()


@pytest.fixture()
def ops():
    return sys.modules["ssh_v2.operations"]


@pytest.fixture()
def ConnectorError():
    return sys.modules["connectors.core.connector"].ConnectorError
