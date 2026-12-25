import time

import pytest
from conftest import SQLI, access

from aegis.cli import main
from aegis.config import load_config


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "aegis.yaml"
    path.write_text(f"data_dir: {tmp_path / 'data'}\n")
    return str(path)


def test_init_writes_a_valid_config(tmp_path, capsys):
    path = str(tmp_path / "etc" / "aegis.yaml")
    assert main(["-c", path, "init"]) == 0
    assert load_config(path).firewall.backend == "dry-run"
    assert main(["-c", path, "check"]) == 0
    assert main(["-c", path, "init"]) == 1


def test_typos_in_config_are_errors(tmp_path, capsys):
    path = tmp_path / "a.yaml"
    path.write_text("firewal: {backend: nftables}\n")
    assert main(["-c", str(path), "check"]) == 1
    assert "firewal" in capsys.readouterr().err


def test_users_tokens_and_audit(config, capsys):
    assert main(["-c", config, "serve"]) == 1  # refuses to start without a user
    assert main(["-c", config, "user", "add", "admin", "--role", "admin", "--generate"]) == 0
    assert main(["-c", config, "token", "create", "edge", "--scope", "ingest"]) == 0
    assert main(["-c", config, "token", "revoke", "nope"]) == 1
    assert main(["-c", config, "verify-audit"]) == 0
    assert "2 entries" in capsys.readouterr().out


def test_rule_replay(config, tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_text(access("203.0.113.9", SQLI) + "\n" + access("203.0.113.9", "/") + "\n")
    assert main(["-c", config, "test-rules", str(log)]) == 0
    out = capsys.readouterr().out
    assert "web-sqli 203.0.113.9" in out and "1 detections" in out


def test_real_workers_run_and_stop(make, tmp_path):
    from aegis.engine import Engine
    from aegis.store import Store

    log = tmp_path / "access.log"
    log.touch()
    h = make(sources=[{"name": "w", "path": str(log), "format": "access"}],
             response={"default_mode": "auto"})
    store = Store(h.config.data_dir / "aegis.db")
    engine = Engine(h.config, store)
    engine.start()
    try:
        time.sleep(0.8)
        with open(log, "a") as f:
            f.write(access("203.0.113.9", SQLI) + "\n")
        deadline = time.time() + 10
        while not engine.firewall.blocked and time.time() < deadline:
            time.sleep(0.05)
        assert engine.alive() and "203.0.113.9" in engine.firewall.blocked
    finally:
        engine.stop()
    assert not engine.alive()
    store.close()
