import json

import pytest
from conftest import SQLI, Harness, access

from phola.responder import ActionError

IP = "203.0.113.9"
AUTO = {"default_mode": "auto"}


def attack(h, ip=IP):
    h.engine.process_lines("access", [access(ip, SQLI)], "web")


def test_default_mode_waits_for_approval(make):
    h = make()
    attack(h)
    h.run()
    assert h.incidents()[0]["status"] == "awaiting_approval"
    assert h.engine.firewall.blocked == {}
    h.responder.decide(1, True, "thandi")
    h.run()
    assert h.engine.firewall.blocked == {IP: 3600}
    assert h.actions()[0]["decided_by"] == "thandi"
    with pytest.raises(ActionError):
        h.responder.decide(1, True, "thandi")


def test_dry_run_never_claims_to_have_blocked(make):
    h = make(response=AUTO)
    attack(h)
    h.run()
    assert h.incidents()[0]["status"] == "dry_run"
    assert h.actions()[0]["dry_run"] == 1


def test_block_expires(make, clock):
    h = make(response=AUTO)
    attack(h)
    h.run()
    clock.now += 3599
    h.responder.expire()
    assert IP in h.engine.firewall.blocked
    clock.now += 2
    h.responder.expire()
    assert h.engine.firewall.blocked == {} and h.actions()[0]["status"] == "expired"


def test_repeats_fold_into_one_incident_and_one_action(make):
    h = make(response=AUTO)
    for _ in range(5):
        attack(h)
        h.run()
    assert len(h.incidents()) == 1 and h.incidents()[0]["count"] == 5
    assert len(h.actions()) == 1


def test_rejection_is_respected(make):
    h = make()
    attack(h)
    h.responder.decide(1, False, "thandi")
    attack(h)
    assert len(h.actions()) == 1 and h.incidents()[0]["status"] == "open"


def test_observe_mode_only_records(make):
    h = make(response={"default_mode": "observe"})
    attack(h)
    assert h.incidents()[0]["status"] == "open" and h.actions() == []


@pytest.mark.parametrize("ip", ["10.1.2.3", "127.0.0.1", "192.168.1.5"])
def test_protected_addresses_are_never_blocked(make, ip):
    h = make(response=AUTO)
    attack(h, ip)
    h.run()
    assert h.actions() == [] and "Not blocked" in h.incidents()[0]["note"]
    with pytest.raises(ActionError):
        h.responder.manual_block(ip, 3600, "", "thandi")


def test_automatic_block_limit_hands_over_to_a_person(make):
    h = make(response=AUTO, firewall={"max_auto_blocks_per_hour": 2})
    for i in range(1, 5):
        attack(h, f"203.0.113.{i}")
    assert [a["status"] for a in h.actions()] == ["approved", "approved", "proposed", "proposed"]


def test_undo_block(make):
    h = make(response=AUTO)
    attack(h)
    h.run()
    h.responder.revert(1, "thandi")
    assert h.engine.firewall.blocked == {}
    attack(h)  # same incident, so the person's decision stands
    assert len(h.actions()) == 1


def test_firewall_failure_is_reported(make):
    h = make(response=AUTO)

    def broken(ip, seconds):
        raise RuntimeError("nft exploded")

    h.engine.firewall.block = broken
    attack(h)
    h.run()
    assert h.incidents()[0]["status"] == "failed"
    assert h.actions()[0]["detail"] == "nft exploded"


def test_blocks_and_interrupted_actions_survive_restart(make, tmp_path, clock):
    h = make(response=AUTO)
    attack(h)
    h.run()
    attack(h, "203.0.113.50")
    h.store.run("UPDATE actions SET status='running' WHERE id=2")
    h.store.close()
    clock.now += 600
    again = Harness(tmp_path, clock, response=AUTO)
    again.responder.startup()
    assert again.engine.firewall.blocked == {IP: 3000}
    assert again.actions()[1]["status"] == "failed"
    again.store.close()


def test_modes_can_change_at_run_time(make):
    h = make()
    h.responder.set_modes({"block_ip": "auto"}, "thandi")
    attack(h)
    assert h.actions()[0]["status"] == "approved"


def test_dismissed_incident_stays_quiet_for_a_day(make, clock):
    h = make()
    attack(h)
    h.store.run("UPDATE incidents SET status='dismissed'")
    clock.now += 80_000
    attack(h)
    assert len(h.incidents()) == 1
    clock.now += 10_000
    attack(h)
    assert len(h.incidents()) == 2


def test_audit_log_detects_tampering(make):
    h = make(response=AUTO)
    attack(h)
    h.run()
    intact, count, _ = h.store.verify_audit()
    assert intact and count >= 2
    h.store.run("UPDATE audit SET detail=? WHERE id=1", (json.dumps({"x": 1}),))
    assert h.store.verify_audit() == (False, 0, 1)


def test_webhook_payload_is_signed(monkeypatch):
    import hashlib
    import hmac

    import httpx

    from phola.config import WebhookConfig
    from phola.notify import Notifier

    seen = []
    monkeypatch.setenv("HOOK", "https://hooks.example/x")
    monkeypatch.setenv("SECRET", "s3cret")
    notifier = Notifier(
        [WebhookConfig(url_env="HOOK", secret_env="SECRET")],
        httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)),
    )
    incident = {"id": 1, "severity": "high", "title": "T", "source": "web"}
    assert notifier.deliver(notifier._targets[0], "incident.created", incident)
    expected = hmac.new(b"s3cret", seen[0].content, hashlib.sha256).hexdigest()
    assert seen[0].headers["x-phola-signature"] == f"sha256={expected}"
