import os
import socket
import subprocess
import sys

import httpx
import pytest

from phola.integrity import IntegrityError
from phola.sources import LogTailer
from phola.vulns import VulnerabilityScanner, read_manifest

AUTO = {"default_mode": "auto"}
SHELL = "<?php sys" + "tem($_" + "GET['c']); ?>"  # split so antivirus ignores this file


# -- files -----------------------------------------------------------------------------


@pytest.fixture
def site(tmp_path):
    path = tmp_path / "site"
    path.mkdir()
    (path / "index.html").write_text("original")
    (path / "index.html").chmod(0o644)
    return path


def watch(make, site, **kwargs):
    h = make(response=kwargs.pop("response", AUTO), integrity={"paths": [str(site)], **kwargs})
    h.engine.tick_integrity()
    return h


def test_modified_file_is_restored_and_can_be_put_back(make, site):
    h = watch(make, site)
    (site / "index.html").write_text("defaced")
    h.engine.tick_integrity()
    h.run()
    assert (site / "index.html").read_text() == "original"
    assert (site / "index.html").stat().st_mode & 0o777 == 0o644
    assert h.incidents()[0]["status"] == "healed"
    h.responder.revert(1, "thandi")
    assert (site / "index.html").read_text() == "defaced"
    h.engine.tick_integrity()
    h.run()
    assert (site / "index.html").read_text() == "defaced"  # the person's choice stands


def test_deleted_file_is_restored(make, site):
    h = watch(make, site)
    (site / "index.html").unlink()
    h.engine.tick_integrity()
    h.run()
    assert (site / "index.html").read_text() == "original"


def test_web_shell_is_quarantined(make, site):
    h = watch(make, site)
    (site / "up.php").write_text(SHELL)
    h.engine.tick_integrity()
    h.run()
    assert not (site / "up.php").exists()
    assert h.incidents()[0]["status"] == "contained"
    assert len(list((h.config.data_dir / "quarantine").iterdir())) == 1


def test_infected_trusted_file_is_restored_not_removed(make, site):
    h = watch(make, site)
    (site / "index.html").write_text(SHELL)
    h.engine.tick_integrity()
    h.run()
    assert (site / "index.html").read_text() == "original"


def test_harmless_new_file_is_only_reported(make, site):
    h = watch(make, site)
    (site / "new.txt").write_text("hello")
    h.engine.tick_integrity()
    h.run()
    assert (site / "new.txt").exists()
    assert h.incidents()[0]["rule"] == "file-added"


def test_existing_malware_never_enters_the_baseline(make, site):
    (site / "old.php").write_text(SHELL)
    h = watch(make, site)
    h.run()
    assert not (site / "old.php").exists()


def test_known_hash(make, site, tmp_path):
    import hashlib

    hashes = tmp_path / "hashes.txt"
    hashes.write_text(f"{hashlib.sha256(b'dropper').hexdigest()}  # sample\n")
    h = watch(make, site, malware_hashes=str(hashes))
    (site / "x.bin").write_bytes(b"dropper")
    h.engine.tick_integrity()
    assert h.incidents()[0]["rule"] == "file-malicious"


def test_changed_again_while_waiting_for_approval(make, site):
    h = watch(make, site, response={"default_mode": "approve"})
    for suffix in ("//1", "//2"):
        (site / "up.php").write_text(SHELL + suffix)
        h.engine.tick_integrity()
    assert len(h.actions()) == 1
    h.responder.decide(1, True, "thandi")
    h.run()
    assert not (site / "up.php").exists()


def test_proposal_closes_when_file_is_fixed_by_hand(make, site):
    h = watch(make, site, response={"default_mode": "approve"})
    (site / "index.html").write_text("oops")
    h.engine.tick_integrity()
    (site / "index.html").write_text("original")
    h.engine.tick_integrity()
    assert h.incidents()[0]["status"] == "resolved" and h.actions()[0]["status"] == "expired"


def test_accepting_a_deployment(make, site):
    h = watch(make, site, response={"default_mode": "approve"})
    (site / "index.html").write_text("version 2")
    (site / "evil.php").write_text(SHELL)
    h.engine.tick_integrity()
    h.engine.accept_baseline("thandi")
    status = {i["rule"]: i["status"] for i in h.incidents()}
    assert status == {"file-modified": "resolved", "file-malicious": "awaiting_approval"}


def test_symlinks_cannot_redirect_a_restore(make, site, tmp_path):
    sub = site / "sub"
    sub.mkdir()
    (sub / "a.txt").write_text("a")
    outside = tmp_path / "outside"
    outside.mkdir()
    h = watch(make, site)
    (sub / "a.txt").unlink()
    sub.rmdir()
    sub.symlink_to(outside)
    with pytest.raises(IntegrityError, match="outside"):
        h.engine.integrity.restore(str(sub / "a.txt"))
    assert list(outside.iterdir()) == []


# -- services -----------------------------------------------------------------------------


@pytest.fixture
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def service(port, command, **heal):
    return [{
        "name": "app", "type": "tcp", "host": "127.0.0.1", "port": port, "interval_seconds": 1,
        "timeout_seconds": 1, "failures": 2,
        "heal": {"command": command, "verify_seconds": 5, **heal},
    }]


def check_twice(h, clock):
    for _ in range(2):
        clock.now += 2
        h.engine.tick_health()


def test_dead_service_is_restarted_and_verified(make, clock, port, tmp_path):
    launcher = (
        "import subprocess,sys;p=subprocess.Popen([sys.executable,'-m','http.server',"
        f"'{port}','--bind','127.0.0.1']);open({str(tmp_path / 'pid')!r},'w').write(str(p.pid))"
    )
    h = make(response=AUTO, services=service(port, [sys.executable, "-c", launcher]))
    clock.now += 2
    h.engine.tick_health()
    assert h.incidents() == []  # one failure is not an outage
    clock.now += 2
    h.engine.tick_health()
    try:
        h.run()
        assert h.incidents()[0]["status"] == "healed"
        clock.now += 2
        h.engine.tick_health()
        assert h.store.one("SELECT status FROM services")["status"] == "ok"
    finally:
        subprocess.run(["kill", (tmp_path / "pid").read_text()], check=False)


def test_command_that_does_not_fix_the_service_is_a_failure(make, clock, port):
    h = make(response=AUTO, services=service(port, ["true"], verify_seconds=1, max_attempts=2))
    for _ in range(3):
        check_twice(h, clock)
        h.run()
    statuses = [a["status"] for a in h.actions()]
    assert statuses == ["failed", "failed", "proposed"]  # breaker: now a person decides
    assert "paused" in h.incidents()[0]["note"]


def test_service_that_recovers_alone_closes_the_proposal(make, clock, port):
    h = make(services=service(port, ["true"]))
    check_twice(h, clock)
    assert h.actions()[0]["status"] == "proposed"
    with socket.create_server(("127.0.0.1", port)):
        clock.now += 2
        h.engine.tick_health()
    assert h.actions()[0]["status"] == "expired" and h.incidents()[0]["status"] == "resolved"


# -- dependencies ----------------------------------------------------------------------------

RECORD = {
    "id": "GHSA-aaaa", "aliases": ["PYSEC-1"], "summary": "Bad thing",
    "database_specific": {"severity": "HIGH"},
    "affected": [{"package": {"name": "Demo_Pkg", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM",
                              "events": [{"introduced": "0"}, {"fixed": "1.4"}]},
                             {"type": "ECOSYSTEM",
                              "events": [{"introduced": "2.0"}, {"fixed": "2.0.5"}]}]}],
}


def fake_osv(request):
    import json

    if request.url.path == "/v1/querybatch":
        results = []
        for q in json.loads(request.content)["queries"]:
            bad = q["package"]["name"] == "demo-pkg" and q["version"] == "1.0"
            results.append({"vulns": [{"id": "PYSEC-1"}, {"id": "GHSA-aaaa"}]} if bad else {})
        return httpx.Response(200, json={"results": results})
    vuln_id = request.url.path.rsplit("/", 1)[1]
    return httpx.Response(200, json=RECORD if vuln_id == "GHSA-aaaa" else {
        **RECORD, "id": "PYSEC-1", "aliases": ["GHSA-aaaa"]})


def scanning(make, manifest, transport=None, **config):
    h = make(response=AUTO, vulnerabilities={"manifests": [str(manifest)], **config})
    scanner = VulnerabilityScanner(
        h.config.vulnerabilities, h.store, transport or httpx.MockTransport(fake_osv)
    )
    h.engine.scanner = h.responder._scanner = scanner
    return h


@pytest.fixture
def manifest(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("# deps\nDemo_Pkg==1.0  # keep\nother==3.1\nloose>=1\n")
    return path


def test_vulnerable_pin_is_patched_and_verified(make, manifest, clock):
    h = scanning(make, manifest)
    h.engine.tick_vulnerabilities()
    assert len(h.store.all("SELECT * FROM vulnerabilities")) == 1  # aliases merged
    clock.now += 1
    h.run()
    assert manifest.read_text() == "# deps\nDemo_Pkg==1.4  # keep\nother==3.1\nloose>=1\n"
    assert h.incidents()[0]["status"] == "patched"
    assert h.store.one("SELECT status FROM vulnerabilities")["status"] == "patched"


def test_failed_install_restores_the_pin(make, manifest, clock):
    before = manifest.read_text()
    h = scanning(make, manifest, post_patch_command=["false"])
    h.engine.tick_vulnerabilities()
    clock.now += 1
    h.run()
    assert manifest.read_text() == before and h.actions()[0]["status"] == "failed"


def test_unverified_patch_is_not_called_patched(make, manifest, clock):
    online = [True]

    def flaky(request):
        return fake_osv(request) if online[0] else httpx.Response(503)

    h = scanning(make, manifest, httpx.MockTransport(flaky))
    h.engine.tick_vulnerabilities()
    online[0] = False
    clock.now += 1
    h.run()
    assert h.incidents()[0]["status"] == "responding"
    online[0] = True
    clock.now += 1
    h.engine.tick_vulnerabilities()
    assert h.incidents()[0]["status"] == "patched"


def test_scan_outage_changes_nothing(make, manifest):
    h = scanning(make, manifest, httpx.MockTransport(lambda r: httpx.Response(500)))
    h.engine.tick_vulnerabilities()
    assert h.store.get_kv("vulnerability_scan")["errors"] == ["requirements.txt: HTTPStatusError"]


def test_package_lock(tmp_path):
    path = tmp_path / "package-lock.json"
    path.write_text('{"packages": {"": {"version": "1"}, "node_modules/@a/b": {"version": "2.0.0"},'
                    '"node_modules/x/node_modules/y": {"version": "3.0.0"}}}')
    assert {(p.name, p.version) for p in read_manifest(path)} == {("@a/b", "2.0.0"), ("y", "3.0.0")}


# -- log following -----------------------------------------------------------------------------


def test_tailer_handles_partial_lines_rotation_truncation_and_restart(make, tmp_path):
    store = make().store
    log = tmp_path / "x.log"
    log.write_text("old\n")
    tail = LogTailer(store, log)
    assert tail.poll() == []
    with open(log, "a") as f:
        f.write("one\ntw")
    assert tail.poll() == ["one"]
    with open(log, "a") as f:
        f.write("o\nlast\n")
    os.rename(log, tmp_path / "x.log.1")
    log.write_text("new\n")
    assert tail.poll() == ["two", "last"]
    assert tail.poll() == ["new"]
    log.write_text("t\n")
    assert tail.poll() == ["t"]
    tail.close()
    with open(log, "a") as f:
        f.write("while down\n")
    assert LogTailer(store, log).poll() == ["while down"]
