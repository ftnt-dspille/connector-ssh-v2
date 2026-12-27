"""
End-to-end proof for the use-case playbook collection "Sample - SSH v2 - <version>".

Runs the playbooks on a live FortiSOAR whose "SSH v2" connector configuration points at a
Linux server, then checks each run's summary against the real state on that server: the
verdict of the host diagnostic is recomputed from the server's own output, a removed lock
really is gone, a staged file has the attachment's size and the requested mode, and the
attachments the runs create are found by name and removed at the end.

Every object the harness creates lives under one fresh directory in the SSH account's home
(named with a random token). The directory, the test alerts and the attachments are removed
at the end whatever the outcome.

Usage:
    python tests/live/test_use_cases_e2e.py --fsr-alias <pyfsr registry alias> \
        [--config "Lab SSH v2"] [--only "Host Diagnostics,Config Drift Check"]

Runs ending "finished with error" are accepted only when the failing step is the one the
case expects to fail (a gated or unreachable step), and the summary must say so.

The file is named test_ so the shelf's test-signal scanner finds it (the populate_test_signals
hints match test_* under tests/). It stays a script, not a pytest case: it needs a live box,
so it skips itself under pytest and only runs when invoked directly.
"""
import argparse
import json
import sys
import time
import uuid
import warnings

if __name__ != "__main__":
    import pytest

    # No pytest cases here: this script needs a live box and pyfsr, which CI does not install.
    pytest.skip("live script: run this file directly", allow_module_level=True)

warnings.filterwarnings("ignore")
from pyfsr.instances import InstanceRegistry  # noqa: E402

COLLECTION_PREFIX = "Sample - SSH v2"
CONNECTOR = "ssh-v2"

FIXTURE = """set -eu
d="$1"
mkdir -p -- "$d/logs"
printf 'ntp server pool.example.com\\nmaxupdateskew 100.0\\n' > "$d/app.conf"
printf 'first\\nsecond\\nfinal line of new.log\\n' > "$d/logs/new.log"
printf 'older entry\\n' > "$d/logs/old.log"
touch -d '2 hours ago' -- "$d/logs/old.log"
printf 'not a log\\n' > "$d/logs/readme.txt"
printf 'stale\\n' > "$d/stale.lock"
touch -d '2 hours ago' -- "$d/stale.lock"
printf 'fresh\\n' > "$d/fresh.lock"
"""


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def text_of(steps):
    out = []
    for s in steps.values():
        res = s.get("result") if isinstance(s, dict) else None
        if isinstance(res, dict) and isinstance(res.get("summary"), str):
            out.append(res["summary"])
    return "\n".join(out)


def run_ok_or_expected_error(r, steps, expected_error_step):
    """Accept 'finished', or 'finished with error' only when the failing step is the expected one."""
    if r.status == "finished":
        return
    failed = [k for k, v in steps.items() if "error" in str(v.get("status", "")).lower()]
    check(r.status == "finished with error" and failed and all(f == expected_error_step for f in failed),
          f"run {r.pk} ended {r.status}; failed steps {failed}")


class Ctx:
    def __init__(self, a, fsr):
        self.a, self.fsr = a, fsr
        self.uuids = {}
        self.base = None
        self.alerts = []
        self.attachments = []
        self.expected_failed = None

    def op(self, opname, **params):
        return self.fsr.connectors.execute(CONNECTOR, opname, config=self.a.config, params=params).data

    def sh(self, command, *args, allowed="0"):
        import json as _j
        return self.op("run_command", command=command, arguments=_j.dumps(list(args)),
                       allowed_exit_codes=allowed, max_output_kb=64)

    def exists(self, path):
        return self.sh("ls", "-d", "--", path, allowed="0,1,2")["exit_code"] == 0

    def run(self, name, **env):
        self.fsr.system_settings.set_playbook_debug_logging(True)
        r = self.fsr.playbooks.run_and_wait(playbook_uuid=self.uuids[name], env=env, timeout=self.a.timeout)
        e = self.fsr.playbooks.run_env(r.pk)
        steps = {k: {"status": v.status, "result": v.result} for k, v in (e.steps or {}).items()}
        return r, steps

    def attachment_ids(self, name):
        res = self.fsr.get("/api/3/attachments", params={"name": name, "$limit": 100})
        return {m["@id"] for m in res.get("hydra:member", [])}


# ---------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------

def c_diag_recomputed(c):
    """Diagnostic verdict must match one recomputed from the server's own output."""
    r, s = c.run("SSH: Host Diagnostics to Record", disk_warn_pct=85, min_free_mem_mb=512)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}: {s}")
    df = c.sh("df", "-P", "/")["stdout"].splitlines()[1].split()
    disk = int(df[4].rstrip("%"))
    mem = c.sh("free", "-m")["stdout"].splitlines()
    avail = int([ln for ln in mem if ln.startswith("Mem:")][0].split()[6])
    failed = len([ln for ln in c.sh("systemctl", "--failed", "--no-legend", "--plain")["stdout"].splitlines() if ln.strip()])
    expect = "WARN" if (disk >= 85 or avail < 512 or failed > 0) else "OK"
    check(t.startswith(expect), f"expected verdict {expect} (disk {disk}, avail {avail}, failed {failed}); summary: {t[:300]}")
    if expect == "OK":
        check(f"disk / at {disk}%" in t, f"disk value not in OK summary (expected {disk}%): {t[:300]}")
    if disk >= 85:
        check(f"disk / at {disk}%" in t, f"disk over the limit not named: {t[:300]}")
    if avail < 512:
        check("available memory" in t, f"low memory not named: {t[:300]}")
    if failed > 0:
        check(f"{failed} failed systemd unit" in t, f"failed units not named: {t[:300]}")
    return f"verdict {expect} matches recomputed disk {disk}%, available {avail} MB, failed {failed}"


def c_diag_alert(c):
    """With a warn level below current use, the verdict is WARN and it is posted on the alert."""
    sev = c.fsr.picklists.resolve("Low", module="alerts", field="severity")
    alert = c.fsr.post("/api/3/alerts", {"name": f"e2e ssh diagnostics {c.base.rsplit('-', 1)[-1]}", "severity": sev})
    c.alerts.append(alert["@id"])
    r, s = c.run("SSH: Host Diagnostics to Record", record=alert["@id"], disk_warn_pct=1, min_free_mem_mb=512)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}")
    check(t.startswith("WARN on"), f"expected WARN with warn level 1%: {t[:300]}")
    time.sleep(2)
    comments = c.fsr.records("alerts").comments(alert["@id"], limit=30)
    found = [m for m in comments if "WARN on" in str(m.get("content", "")) and "disk / at" in str(m.get("content", ""))]
    check(found, f"the alert has no WARN comment; comments on it: {len(comments)}")
    return "WARN verdict posted as a comment on the alert"


def c_lock_remove(c):
    path = f"{c.base}/stale.lock"
    r, s = c.run("SSH: Remediate Stale Lock With Gate", lock_path=path, max_age_min=60)
    t = text_of(s)
    run_ok_or_expected_error(r, s, None)
    check(t.startswith("REMOVED"), f"expected REMOVED: {t[:300]}")
    check(not c.exists(path), "stale lock still exists on the server after the run")
    return "stale lock removed and verified gone on the server"


def c_lock_fresh(c):
    path = f"{c.base}/fresh.lock"
    r, s = c.run("SSH: Remediate Stale Lock With Gate", lock_path=path, max_age_min=60)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}")
    check(t.startswith("NOT REMOVED") and "younger" in t, f"expected younger-than refusal: {t[:300]}")
    check(c.exists(path), "fresh lock was removed although it is younger than the limit")
    return "fresh lock refused and still present on the server"


def c_lock_missing(c):
    path = f"{c.base}/no-such.lock"
    r, s = c.run("SSH: Remediate Stale Lock With Gate", lock_path=path, max_age_min=60)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}")
    check(t.startswith("NOT REMOVED") and "not a regular file" in t, f"expected missing branch: {t[:300]}")
    check(not c.exists(path), "a missing path appeared")
    return "missing lock reported, nothing changed"


def c_drift_missing(c):
    name = f"e2e-drift-{c.base.rsplit('-', 1)[-1]}.conf"
    before = c.attachment_ids(name)
    r, s = c.run("SSH: Config Drift Check", config_path=f"{c.base}/app.conf",
                 expected_lines="ntp server pool.example.com\nmaxupdateskew 100.0\nsecret-line-not-present",
                 attachment_name=name)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}: {t[:200]}")
    check(t.startswith("DRIFT") and "1 of 3 expected lines are missing" in t and "secret-line-not-present" in t,
          f"expected one missing line: {t[:400]}")
    new = c.attachment_ids(name) - before
    check(new, "the config copy was not saved as an attachment")
    c.attachments.extend(new)
    return "drift reported with the missing line; config copy attached"


def c_drift_match(c):
    name = f"e2e-match-{c.base.rsplit('-', 1)[-1]}.conf"
    before = c.attachment_ids(name)
    r, s = c.run("SSH: Config Drift Check", config_path=f"{c.base}/app.conf",
                 expected_lines="ntp server pool.example.com\nmaxupdateskew 100.0", attachment_name=name)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}")
    check(t.startswith("MATCH") and "all 2 expected lines are present" in t, f"expected MATCH: {t[:300]}")
    new = c.attachment_ids(name) - before
    check(new, "the config copy was not saved as an attachment")
    c.attachments.extend(new)
    return "all expected lines matched; config copy attached"


def c_logs(c):
    before = c.attachment_ids("new.log")
    r, s = c.run("SSH: Collect Newest Log as Attachment", log_dir=f"{c.base}/logs", tail_lines=2, max_size_mb=1)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}: {t[:200]}")
    check(t.startswith("COLLECTED: new.log"), f"expected new.log picked as newest: {t[:300]}")
    check("final line of new.log" in t and "second" in t, f"tail lines missing from summary: {t[:300]}")
    new = c.attachment_ids("new.log") - before
    check(new, "the log was not saved as an attachment")
    c.attachments.extend(new)
    return "newest log picked (old.log ignored), tail shown, attachment saved"


def c_stage(c):
    src = c.op("download_file", remote_path=f"{c.base}/app.conf", attachment_name=f"e2e-stage-src-{c.base.rsplit('-', 1)[-1]}.conf")
    iri = src["attachment"]["@id"]
    c.attachments.append(iri)
    dest = f"{c.base}/staged.conf"
    r, s = c.run("SSH: Stage Attachment on Server and Verify", attachment=iri, remote_path=dest, mode="0640")
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}: {t[:200]}")
    check(t.startswith("STAGED"), f"expected STAGED: {t[:300]}")
    st = c.sh("stat", "-c", "%s %a", "--", dest)["stdout"].split()
    check(int(st[0]) == int(src["bytes"]) and st[1] == "640",
          f"server shows size/mode {st}, attachment bytes {src['bytes']}")
    return f"staged file on server: {st[0]} bytes, mode {st[1]}, matches the attachment"


def c_stage_bad(c):
    dest = f"{c.base}/never.conf"
    r, s = c.run("SSH: Stage Attachment on Server and Verify",
                 attachment="/api/3/attachments/00000000-0000-0000-0000-000000000000", remote_path=dest, mode="0644")
    t = text_of(s)
    run_ok_or_expected_error(r, s, "Upload")
    check(t.startswith("NOT STAGED"), f"expected NOT STAGED: {t[:300]}")
    check(not c.exists(dest), "a destination file was created for a failed upload")
    return "bad attachment: upload failed, summary says NOT STAGED, nothing created"


def c_hostkey_match(c):
    fp = c.op("get_host_key")["host_key_fingerprint"]
    r, s = c.run("SSH: Verify Host Key Identity", expected_fingerprint=fp)
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}")
    check(t.startswith("TRUSTED"), f"expected TRUSTED: {t[:300]}")
    return "expected fingerprint matched the live key"


def c_hostkey_mismatch(c):
    r, s = c.run("SSH: Verify Host Key Identity", expected_fingerprint="SHA256:not-the-live-key")
    t = text_of(s)
    check(r.status == "finished", f"run {r.pk} {r.status}")
    check(t.startswith("UNTRUSTED"), f"expected UNTRUSTED: {t[:300]}")
    return "wrong fingerprint reported as UNTRUSTED"


CASES = [
    ("SSH: Host Diagnostics to Record", c_diag_recomputed),
    ("SSH: Host Diagnostics to Record (alert)", c_diag_alert),
    ("SSH: Remediate Stale Lock With Gate", c_lock_remove),
    ("SSH: Remediate Stale Lock With Gate (fresh)", c_lock_fresh),
    ("SSH: Remediate Stale Lock With Gate (missing)", c_lock_missing),
    ("SSH: Config Drift Check", c_drift_missing),
    ("SSH: Config Drift Check (match)", c_drift_match),
    ("SSH: Collect Newest Log as Attachment", c_logs),
    ("SSH: Stage Attachment on Server and Verify", c_stage),
    ("SSH: Stage Attachment on Server and Verify (bad attachment)", c_stage_bad),
    ("SSH: Verify Host Key Identity", c_hostkey_match),
    ("SSH: Verify Host Key Identity (mismatch)", c_hostkey_mismatch),
]


def cleanup(c):
    for iri in c.alerts:
        try:
            c.fsr.delete(iri)
        except Exception as e:  # noqa: BLE001
            print(f"cleanup alert: {type(e).__name__}: {str(e)[:150]}")
    for iri in c.attachments:
        try:
            c.fsr.delete(iri)
        except Exception as e:  # noqa: BLE001
            print(f"cleanup attachment: {type(e).__name__}: {str(e)[:150]}")
    if c.base:
        try:
            c.sh("rm", "-rf", "--", c.base)
        except Exception as e:  # noqa: BLE001
            print(f"cleanup directory: {type(e).__name__}: {str(e)[:150]}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--config", default="Lab SSH v2")
    p.add_argument("--only")
    p.add_argument("--timeout", type=int, default=240)
    a = p.parse_args()
    fsr = InstanceRegistry.load().client(a.fsr_alias)
    c = Ctx(a, fsr)
    cols = fsr.get("/api/3/workflow_collections", params={"name$like": f"{COLLECTION_PREFIX}%", "$limit": 10})
    newest = sorted(cols["hydra:member"], key=lambda x: x["name"])
    check(newest, "sample collection not installed")
    wfs = fsr.get("/api/3/workflows", params={"collection": newest[-1]["@id"], "$limit": 100,
                                              "$export": "false", "$fields": "name,uuid"})
    c.uuids = {w["name"]: w["uuid"] for w in wfs["hydra:member"]}
    home = c.op("run_command", command="pwd", allowed_exit_codes="0")["stdout"].strip()
    c.base = f"{home}/soar-e2e-ssh-{uuid.uuid4().hex[:8]}"
    print(f"collection {newest[-1]['name']}: {len(c.uuids)} playbooks; fixture directory created under the SSH account home", flush=True)
    only = {x.strip() for x in a.only.split(",")} if a.only else None
    results = []
    try:
        c.op("run_script", interpreter="bash", script=FIXTURE, arguments=json.dumps([c.base]), allowed_exit_codes="0")
        for name, fn in CASES:
            if only and not any(o in name for o in only):
                continue
            t0 = time.time()
            try:
                ev = fn(c)
                results.append((name, "PASS", f"{ev} [{time.time() - t0:.0f}s]"))
            except Exception as e:  # noqa: BLE001
                results.append((name, "FAIL", f"{type(e).__name__}: {e}"[:500]))
            print(f"{results[-1][1]:<5} {name}: {results[-1][2]}", flush=True)
    finally:
        cleanup(c)
        fsr.system_settings.set_playbook_debug_logging(False)
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{sum(r[1] == 'PASS' for r in results)} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
