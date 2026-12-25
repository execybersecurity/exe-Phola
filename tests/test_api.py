import pytest
from conftest import SQLI, access
from fastapi.testclient import TestClient

from phola.api import create_app
from phola.security import Accounts, hash_password, verify_password

PASSWORD = "correct horse battery"


@pytest.fixture
def h(make):
    return make()


@pytest.fixture
def app(h):
    accounts = Accounts(h.store)
    for role in ("viewer", "analyst", "admin"):
        accounts.set_user(role, PASSWORD, role)
    return create_app(h.engine, run_engine=False)


def sign_in(app, role):
    client = TestClient(app)
    body = {"username": role, "password": PASSWORD}
    assert client.post("/api/v1/login", json=body).status_code == 200
    client.headers["X-CSRF-Token"] = client.get("/api/v1/me").json()["csrf"]
    return client


READS = ["me", "overview", "incidents", "actions", "traffic", "services", "host",
         "vulnerabilities", "settings", "reports/summary", "reports/incidents.csv", "reports/print"]


def test_everything_needs_a_session(app):
    client = TestClient(app)
    for path in [*READS, "audit", "incidents/1", "stream"]:
        assert client.get(f"/api/v1/{path}").status_code == 401, path
    for path in ("ingest", "blocks", "scan", "baseline", "actions/1/approve", "logout"):
        assert client.post(f"/api/v1/{path}", json={}).status_code in (401, 422), path
    assert client.get("/metrics").status_code == 401
    assert client.get("/healthz").json() == {"status": "ok"}


def test_viewer_can_read_everything_but_the_audit_log(app):
    client = sign_in(app, "viewer")
    for path in READS:
        assert client.get(f"/api/v1/{path}").status_code == 200, path
    assert client.get("/api/v1/audit").status_code == 403


def test_roles(app, h):
    h.engine.process_lines("access", [access("203.0.113.9", SQLI)], "web")
    assert sign_in(app, "viewer").post("/api/v1/actions/1/approve").status_code == 403
    analyst = sign_in(app, "analyst")
    modes = {"modes": {"block_ip": "auto"}}
    assert analyst.put("/api/v1/settings/modes", json=modes).status_code == 403
    assert analyst.post("/api/v1/actions/1/approve").status_code == 200
    assert analyst.post("/api/v1/actions/1/approve").status_code == 409
    assert analyst.post("/api/v1/actions/99/approve").status_code == 404
    admin = sign_in(app, "admin")
    assert admin.put("/api/v1/settings/modes", json=modes).json()["block_ip"] == "auto"
    assert admin.get("/api/v1/audit").json()["intact"] is True


def test_csrf_token_is_required(app):
    client = sign_in(app, "analyst")
    client.headers["X-CSRF-Token"] = "wrong"
    assert client.post("/api/v1/blocks", json={"ip": "203.0.113.1"}).status_code == 403


def test_cookie_flags_and_headers(app):
    client = TestClient(app, base_url="https://testserver")
    reply = client.post("/api/v1/login", json={"username": "admin", "password": PASSWORD})
    cookie = reply.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    assert "script-src 'self'" in client.get("/").headers["content-security-policy"]


def test_login_is_throttled(app):
    client = TestClient(app)
    bad = {"username": "admin", "password": "wrong"}
    assert [client.post("/api/v1/login", json=bad).status_code for _ in range(6)] == [401] * 5 + [429]


def test_logout_ends_the_session(app):
    client = sign_in(app, "viewer")
    cookie = client.cookies["phola_session"]
    client.post("/api/v1/logout")
    client.cookies.set("phola_session", cookie)
    assert client.get("/api/v1/me").status_code == 401


def test_password_change_ends_sessions(app, h):
    client = sign_in(app, "viewer")
    Accounts(h.store).set_user("viewer", PASSWORD + "!", "viewer")
    assert client.get("/api/v1/me").status_code == 401


def test_passwords():
    stored = hash_password("a long password")
    assert verify_password("a long password", stored) and not verify_password("other", stored)


def test_manual_block_and_undo(app, h):
    client = sign_in(app, "analyst")
    assert client.post("/api/v1/blocks", json={"ip": "nope"}).status_code == 409
    assert client.post("/api/v1/blocks", json={"ip": "10.0.0.1"}).status_code == 409
    action = client.post("/api/v1/blocks", json={"ip": "203.0.113.7"}).json()["action"]
    h.run()
    assert "203.0.113.7" in h.engine.firewall.blocked
    assert client.post(f"/api/v1/actions/{action}/revert").status_code == 200
    assert h.engine.firewall.blocked == {}


def test_dismiss(app, h):
    h.engine.process_lines("access", [access("203.0.113.9", SQLI)], "web")
    client = sign_in(app, "analyst")
    assert client.post("/api/v1/incidents/1/dismiss").status_code == 200
    detail = client.get("/api/v1/incidents/1").json()
    assert detail["status"] == "dismissed" and detail["actions"][0]["status"] == "rejected"


def test_ingest_scopes(app, h):
    accounts = Accounts(h.store)
    body = {"source": "edge", "format": "access", "lines": [access("203.0.113.9", SQLI), "junk"]}
    client = TestClient(app)

    def send(token):
        return client.post("/api/v1/ingest", json=body, headers={"Authorization": f"Bearer {token}"})

    assert send(accounts.create_token("prom", "metrics")).status_code == 401
    token = accounts.create_token("edge", "ingest")
    assert send(token).json() == {"accepted": 1, "ignored": 1}
    assert h.incidents()[0]["source"] == "edge/edge"
    accounts.revoke_token("edge")
    assert send(token).status_code == 401


def test_metrics(app, h):
    h.engine.process_lines("access", [access("203.0.113.9", SQLI)], "web")
    token = Accounts(h.store).create_token("prom", "metrics")
    text = TestClient(app).get("/metrics", headers={"Authorization": f"Bearer {token}"}).text
    assert 'phola_incidents{severity="high",status="awaiting_approval"} 1' in text


def test_search_and_filters(app, h):
    h.engine.process_lines("access", [access("203.0.113.9", SQLI)], "web")
    client = sign_in(app, "viewer")

    def total(query):
        return client.get(f"/api/v1/incidents?{query}").json()["total"]

    assert total("q=113.9&state=active&severity=high") == 1
    assert total("q=%25") == 0 and total("state=closed") == 0
    assert client.get("/api/v1/incidents?severity=bogus").status_code == 422


def test_csv_neutralises_formulas(app, h):
    h.store.run(
        "INSERT INTO incidents(created,updated,rule,title,severity,source,status,target) "
        "VALUES(?,?,'r','t','low','s','open','=cmd()')", (h.clock(), h.clock()))
    assert "'=cmd()" in sign_in(app, "viewer").get("/api/v1/reports/incidents.csv").text


def test_oversized_and_chunked_bodies_are_refused(app):
    client = TestClient(app)
    assert client.post("/api/v1/login", content=b"x" * (10 * 1024 * 1024 + 1)).status_code == 413
    assert client.post("/api/v1/login", content=iter([b"x"])).status_code == 411
