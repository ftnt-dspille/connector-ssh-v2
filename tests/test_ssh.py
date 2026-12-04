"""Behaviour against a real SSH server. Each test names the 2.1.3 defect it guards, where there is one."""

from __future__ import annotations

import ast
import json
import time
from pathlib import Path

import paramiko
import pytest

PKG = Path(__file__).resolve().parents[1] / "ssh-v2"


def test_runs_a_command(server, ops):
    out = ops.run_command(server.config(), {"command": "echo hello"})
    assert out["stdout"] == "hello\n" and out["exit_code"] == 0 and out["timed_out"] is False


@pytest.mark.parametrize("value", ["my file.txt", "O'Brien", "host1; id", "$HOME", "`whoami`", "café", "a\"b", "-n"])
def test_arguments_are_quoted(server, ops, value):
    # 2.1.3: "host1; id" ran id, "O'Brien" broke the command, "$HOME" expanded.
    out = ops.run_command(server.config(), {"command": "printf '[%s]\\n'", "arguments": value})
    assert out["stdout"] == f"[{value}]\n"


def test_arguments_list_and_json(server, ops):
    a = ops.run_command(server.config(), {"command": "printf '[%s]'", "arguments": ["a b", "c"]})
    b = ops.run_command(server.config(), {"command": "printf '[%s]'", "arguments": '["a b", "c"]'})
    c = ops.run_command(server.config(), {"command": "printf '[%s]'", "arguments": "a b\nc"})
    assert a["stdout"] == b["stdout"] == c["stdout"] == "[a b][c]"


def test_long_quiet_command_outlives_connect_timeout(server, ops):
    # 2.1.3: a command quiet for longer than Timeout (10 s) failed with an empty error.
    out = ops.run_command(server.config(connect_timeout=1), {"command": "sleep 3; echo done"})
    assert out["stdout"] == "done\n"


def test_command_timeout_has_a_message(server, ops, ConnectorError):
    t0 = time.monotonic()
    with pytest.raises(ConnectorError, match=r"did not finish within 1s.*Output so far: started"):
        ops.run_command(server.config(), {"command": "echo started; sleep 20", "command_timeout": 1})
    assert time.monotonic() - t0 < 10


def test_big_stderr_does_not_stall(server, ops):
    # Neither pipe can fill while the other is drained.
    cmd = "head -c 3000000 /dev/zero | tr '\\0' e >&2; echo ok"
    out = ops.run_command(server.config(), {"command": cmd, "max_output_kb": 4096})
    assert out["stdout"] == "ok\n" and len(out["stderr"]) == 3000000


def test_output_cap_sets_truncated(server, ops):
    out = ops.run_command(server.config(), {"command": "head -c 5000 /dev/zero | tr '\\0' x", "max_output_kb": 1})
    assert len(out["stdout"]) == 1024 and out["truncated"] is True


def test_exit_codes(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match=r"exited with 3.*stderr: bad"):
        ops.run_command(server.config(), {"command": "echo bad >&2; exit 3"})
    assert ops.run_command(server.config(), {"command": "exit 3", "allowed_exit_codes": "0,3"})["exit_code"] == 3
    assert ops.run_command(server.config(), {"command": "exit 7", "allowed_exit_codes": "*"})["exit_code"] == 7


def test_no_pty_by_default(server, ops):
    # 2.1.3 always asked for a pty, so output came back with CR LF.
    ops.run_command(server.config(), {"command": "true"})
    ops.run_command(server.config(), {"command": "true", "use_pty": True})
    assert server.ptys[-2:] == [False, True]


def test_sudo_password_goes_on_stdin():
    # 2.1.3 ran "echo <password> | sudo <cmd>": the password was on the command line.
    import sys

    secret = "pw-on-stdin-only"  # pragma: allowlist secret
    cmd, data = sys.modules["ssh_v2.client"].with_sudo("id -u", secret)
    assert secret not in cmd and data == (secret + "\n").encode()
    assert cmd == "sudo -S -p '' -- sh -c 'id -u'"


def test_run_script_on_stdin(server, ops):
    script = 'echo "args: $1|$2"\nwhoami >/dev/null && echo ran'
    out = ops.run_script(server.config(), {"interpreter": "sh", "script": script, "arguments": ["x y", "$z"]})
    assert out["stdout"] == "args: x y|$z\nran\n"


def test_wrong_password(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Authentication failed"):
        ops.run_command(server.config(password="wrong"), {"command": "true"})  # pragma: allowlist secret


def test_refused_port_is_retried_then_reported(ops, ConnectorError):
    cfg = {"host": "127.0.0.1", "port": 1, "username": "u", "password": "p", "connect_timeout": 1}  # pragma: allowlist secret
    with pytest.raises(ConnectorError, match="Could not connect to 127.0.0.1:1"):
        ops.run_command(cfg, {"command": "true"})


def test_host_key_pinning(server, ops, ConnectorError):
    fp = ops.get_host_key(server.config(), {})["host_key_fingerprint"]
    assert fp.startswith("SHA256:")
    pinned = server.config(host_key_policy="Pin Host Key Fingerprint", host_key_fingerprint=fp)
    assert ops.run_command(pinned, {"command": "echo ok"})["stdout"] == "ok\n"
    wrong = server.config(host_key_policy="Pin Host Key Fingerprint", host_key_fingerprint="SHA256:AAAA")
    with pytest.raises(ConnectorError, match="Host key mismatch"):
        ops.run_command(wrong, {"command": "true"})


def test_private_key_auth(server, ops, tmp_path):
    key = paramiko.Ed25519Key.from_private_key_file(str(Path(__file__).parent / ".host_key"))
    pem = (Path(__file__).parent / ".host_key").read_text()
    assert key
    out = ops.run_command(server.config(auth_type="Private Key", password="", private_key=pem), {"command": "echo k"})
    assert out["stdout"] == "k\n"


def test_list_directory(server, ops, tmp_path):
    (tmp_path / "b.txt").write_text("hi")
    (tmp_path / "a").mkdir()
    out = ops.list_directory(server.config(), {"path": "/"})
    names = [(e["name"], e["type"]) for e in out["entries"]]
    assert ("a", "dir") in names and ("b.txt", "file") in names


def test_concurrent_runs(server, ops):
    import concurrent.futures as cf

    with cf.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda i: ops.run_command(server.config(), {"command": "echo", "arguments": [str(i)]}),
                          range(8)))
    assert sorted(r["stdout"] for r in res) == sorted(f"{i}\n" for i in range(8))


def test_config_validation(ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Host is required"):
        ops.run_command({"username": "u", "password": "p"}, {"command": "true"})  # pragma: allowlist secret
    with pytest.raises(ConnectorError, match="Port must be between"):
        ops.run_command({"host": "h", "username": "u", "password": "p", "port": 70000}, {"command": "true"})


# --------------------------------------------------------------------------- #
# Package coherence
# --------------------------------------------------------------------------- #


def test_info_json_matches_operations(ops):
    info = json.loads((PKG / "info.json").read_text())
    assert {o["operation"] for o in info["operations"]} == set(ops.operations)
    notes = (PKG / "release_notes.md").read_text()
    assert f"#### {info['version']}" in notes


def test_sources_are_latin1_clean():
    # FortiSOAR loads connector sources as latin-1: no en/em dashes or other non-latin-1 text in shipped files.
    for path in PKG.rglob("*"):
        if path.suffix in (".py", ".json", ".md", ".txt", ".yaml"):
            path.read_text(encoding="utf-8").encode("latin-1")


def test_operations_only_call_real_paramiko_methods():
    tree = ast.parse((PKG / "client.py").read_text() + (PKG / "operations.py").read_text())
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id in ("client", "channel", "sftp", "transport")}
    real = set(dir(paramiko.SSHClient)) | set(dir(paramiko.Channel)) | set(dir(paramiko.SFTPClient)) | set(
        dir(paramiko.Transport))
    assert used <= real, used - real
