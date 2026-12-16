"""The SFTP file operations and the connector dispatch, offline.

The FortiSOAR runtime helpers (`connectors.cyops_utilities`, `django.conf`) do not exist off
the appliance, so each test injects fakes for them into `sys.modules`: a download helper that
points at a real local file and an upload helper that records what it was handed. The SFTP
side runs against the in-process server from conftest (rooted at the test's tmp_path, which is
also the SFTP root and the exec cwd), so every path a real box would take is exercised.
"""

from __future__ import annotations

import os
import sys
import types

import pytest


@pytest.fixture()
def cyops(monkeypatch, tmp_path):
    """Fake FortiSOAR runtime: downloads resolve to a real local file, uploads are recorded."""
    downloads: list[str] = []
    uploads: list[dict] = []
    local_file = tmp_path / "local-source.txt"
    local_file.write_text("attachment body\n")

    def fake_download(iri):
        downloads.append(iri)
        return {"cyops_file_path": str(local_file), "filename": "source.txt"}

    def fake_upload(file_path, filename, create_attachment=True, name=None, description=None):
        uploads.append({"file_path": file_path, "filename": filename, "name": name,
                        "description": description, "create_attachment": create_attachment})
        return {"@id": "/api/3/attachments/e2e-fake", "name": name or filename}

    def fake_make_request(iri, method):
        return {"file": {"@id": "/api/3/files/download-me"}}

    builtins_mod = types.ModuleType("connectors.cyops_utilities.builtins")
    builtins_mod.download_file_from_cyops = fake_download
    builtins_mod.upload_file_to_cyops = fake_upload
    crudhub_mod = types.ModuleType("connectors.cyops_utilities.crudhub")
    crudhub_mod.make_cyops_request = fake_make_request
    utils_mod = types.ModuleType("connectors.cyops_utilities")
    utils_mod.__path__ = []
    (tmp_path / "tmp").mkdir()  # the fake TMP_FILE_ROOT the staging files land in
    django_conf = types.ModuleType("django.conf")
    django_conf.settings = types.SimpleNamespace(TMP_FILE_ROOT=str(tmp_path / "tmp"))  # exercised: relative paths join the root
    django_mod = types.ModuleType("django")
    django_mod.__path__ = []
    for name, mod in [("connectors.cyops_utilities", utils_mod),
                      ("connectors.cyops_utilities.builtins", builtins_mod),
                      ("connectors.cyops_utilities.crudhub", crudhub_mod),
                      ("django", django_mod), ("django.conf", django_conf)]:
        monkeypatch.setitem(sys.modules, name, mod)
    return types.SimpleNamespace(downloads=downloads, uploads=uploads, local_file=local_file)


@pytest.fixture()
def conn():
    return sys.modules["ssh_v2.connector"].SshV2()


def _sftp_path(name: str) -> str:
    return f"/{name}"  # the SFTP root is the test's tmp_path


# --------------------------------------------------------------------------- #
# Upload
# --------------------------------------------------------------------------- #


def test_upload_puts_file_and_sets_mode(server, ops, cyops, tmp_path):
    out = ops.upload_file(server.config(), {"file": str(cyops.local_file),
                                            "remote_path": _sftp_path("staged"), "mode": "0640"})
    assert out["remote_path"] == "/staged" and out["host"] == server.config()["host"]
    assert out["bytes"] == len("attachment body\n")
    st = os.stat(tmp_path / "staged")
    assert st.st_size == out["bytes"] and oct(st.st_mode & 0o7777) == "0o640"


def test_upload_to_directory_keeps_the_file_name(server, ops, cyops, tmp_path):
    ops.run_command(server.config(), {"command": "mkdir", "arguments": ["dir"]})  # exec cwd is the SFTP root
    ops.upload_file(server.config(), {"file": str(cyops.local_file), "remote_path": "/dir/"})
    assert (tmp_path / "dir" / "source.txt").read_text() == "attachment body\n"


def test_upload_rejects_a_non_octal_mode(server, ops, cyops, ConnectorError):
    with pytest.raises(ConnectorError, match="Mode must be octal"):
        ops.upload_file(server.config(), {"file": str(cyops.local_file), "remote_path": "/x", "mode": "999"})


def test_upload_requires_a_remote_path(server, ops, cyops, ConnectorError):
    with pytest.raises(ConnectorError, match="Remote Path is required"):
        ops.upload_file(server.config(), {"file": str(cyops.local_file), "remote_path": " "})


def test_upload_without_the_runtime_helpers(server, ops, monkeypatch, ConnectorError):
    monkeypatch.delitem(sys.modules, "connectors", raising=False)
    with pytest.raises(ConnectorError, match="runtime helpers unavailable"):
        ops.upload_file(server.config(), {"file": "/tmp/nope", "remote_path": "/x"})


# --------------------------------------------------------------------------- #
# Download
# --------------------------------------------------------------------------- #


def test_download_creates_an_attachment(server, ops, cyops, tmp_path):
    (tmp_path / "remote.log").write_text("line one\nline two\n")
    out = ops.download_file(server.config(), {"remote_path": "/remote.log", "attachment_name": "kept log"})
    assert out["filename"] == "remote.log" and out["bytes"] == len("line one\nline two\n")
    assert out["attachment"]["@id"] == "/api/3/attachments/e2e-fake" and out["host"] == server.config()["host"]
    up = cyops.uploads[0]
    assert up["filename"] == "remote.log" and up["name"] == "kept log" and up["create_attachment"] is True
    assert "remote.log" in up["description"] and "Downloaded from" in up["description"]
    assert not os.path.exists(up["file_path"]), "the staging file was left on disk"


def test_download_names_the_file_after_the_remote_path(server, ops, cyops, tmp_path):
    (tmp_path / "deep").mkdir()
    (tmp_path / "deep" / "app.log").write_text("x\n")
    out = ops.download_file(server.config(), {"remote_path": "/deep/app.log"})
    assert out["filename"] == "app.log" and cyops.uploads[0]["name"] == "app.log"


def test_download_refuses_an_oversized_file(server, ops, cyops, tmp_path, ConnectorError):
    (tmp_path / "big.bin").write_bytes(b"x" * (1536 * 1024))
    with pytest.raises(ConnectorError, match="over Max Size"):
        ops.download_file(server.config(), {"remote_path": "/big.bin", "max_size_mb": 1})
    assert not cyops.uploads, "an oversized file must never reach the attachment upload"


def test_download_reports_a_missing_file(server, ops, cyops, ConnectorError):
    with pytest.raises(ConnectorError, match="not found on"):
        ops.download_file(server.config(), {"remote_path": "/no-such-file.bin"})


def test_upload_from_an_attachment_iri(server, ops, cyops, tmp_path):
    ops.upload_file(server.config(), {"file": "/api/3/attachments/some-attachment",
                                      "remote_path": "/from-iri", "mode": "0644"})
    # the attachment IRI is resolved to its file IRI first, then downloaded
    assert cyops.downloads == ["/api/3/files/download-me"]
    assert (tmp_path / "from-iri").read_text() == "attachment body\n"


# --------------------------------------------------------------------------- #
# List directory
# --------------------------------------------------------------------------- #


def test_list_directory_sorts_and_types(server, ops, tmp_path):
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "b.log").write_text("x" * 5)
    (tmp_path / "logs" / "a.log").write_text("y")
    out = ops.list_directory(server.config(), {"path": "/logs"})
    names = [e["name"] for e in out["entries"]]
    assert out["count"] == 2 and names == sorted(names)
    kinds = {e["name"]: e["type"] for e in out["entries"]}
    assert set(kinds.values()) == {"file"}
    entry = out["entries"][0]
    assert set(entry) == {"name", "type", "size", "mode", "modified"} and entry["size"] > 0


def test_list_directory_defaults_to_the_root(server, ops, tmp_path):
    (tmp_path / "here.txt").write_text("x")
    out = ops.list_directory(server.config(), {})
    assert any(e["name"] == "here.txt" for e in out["entries"])


def test_list_directory_reports_a_missing_path(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Cannot list"):
        ops.list_directory(server.config(), {"path": "/no-such-dir"})


# --------------------------------------------------------------------------- #
# Dispatch and health
# --------------------------------------------------------------------------- #


def test_connector_dispatch_runs_the_operation(server, conn):
    out = conn.execute(server.config(), "run_command", {"command": "echo", "arguments": ["dispatched"]})
    assert out["stdout"] == "dispatched\n" and out["exit_code"] == 0


def test_connector_dispatch_rejects_an_unknown_operation(conn, ConnectorError):
    with pytest.raises(ConnectorError, match="Unsupported operation"):
        conn.execute({}, "reboot_everything", {})


def test_check_health_runs_a_real_session(server, conn):
    assert conn.check_health(server.config()) is True


def test_health_returns_the_fingerprint(ops, server):
    out = ops.health(server.config())
    assert out["host"] == server.config()["host"]
    assert out["host_key_fingerprint"].startswith("SHA256:")


def test_get_host_key_is_health(ops, server):
    out = ops.get_host_key(server.config(), {})
    assert out["host_key_fingerprint"].startswith("SHA256:")


# --------------------------------------------------------------------------- #
# Parameter and argument errors
# --------------------------------------------------------------------------- #


def test_arguments_bad_json(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="does not parse"):
        ops.run_command(server.config(), {"command": "echo", "arguments": "[not json"})


def test_exit_codes_reject_words(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="is not a number"):
        ops.run_command(server.config(), {"command": "echo", "allowed_exit_codes": "zero"})


def test_exit_codes_star_accepts_anything(server, ops):
    out = ops.run_command(server.config(), {"command": "sh -c 'exit 3'", "allowed_exit_codes": "*"})
    assert out["exit_code"] == 3


def test_run_script_refuses_sudo(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="not supported together with a script"):
        ops.run_script(server.config(), {"script": "echo hi", "use_sudo": True})


def test_run_script_requires_a_script(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Script is required"):
        ops.run_script(server.config(), {"script": "   "})


def test_max_output_kb_bounds(server, ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Max Output"):
        ops.run_command(server.config(), {"command": "echo hi", "max_output_kb": 0})


def test_config_rejects_a_bad_port(ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Port must be"):
        ops.SshConfig.from_dict({"host": "h", "username": "u", "auth_type": "Password",
                                 "password": "p", "port": 70000})


def test_config_rejects_a_bad_auth_type(ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Authentication Type"):
        ops.SshConfig.from_dict({"host": "h", "username": "u", "auth_type": "Kerberos"})


def test_config_requires_the_pinned_fingerprint(ops, ConnectorError):
    with pytest.raises(ConnectorError, match="Host Key Fingerprint is required"):
        ops.SshConfig.from_dict({"host": "h", "username": "u", "auth_type": "Password",
                                 "password": "p", "host_key_policy": "Pin Host Key Fingerprint"})
