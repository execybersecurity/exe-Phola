"""HTTP API, live updates and the dashboard's static files."""

import asyncio
import json
import queue
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from importlib import resources
from typing import Annotated, Any, Literal

import psutil
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import Field, StringConstraints

from phola import __version__, report
from phola.config import ActionKind, Mode, Strict
from phola.engine import Engine
from phola.responder import ActionError
from phola.security import ROLES, Accounts, Throttle

COOKIE = "phola_session"
MAX_BODY = 10 * 1024 * 1024
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class LoginBody(Strict):
    username: str = Field(max_length=64)
    password: str = Field(max_length=1024)


class BlockBody(Strict):
    ip: str = Field(max_length=64)
    seconds: int = Field(3600, ge=60, le=2_592_000)
    reason: str = Field("", max_length=300)


class ModesBody(Strict):
    modes: dict[ActionKind, Mode]


class IngestBody(Strict):
    source: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    format: Literal["access", "sshd", "json"]
    lines: list[Annotated[str, StringConstraints(max_length=8192)]] = Field(max_length=5000)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_app(engine: Engine, *, run_engine: bool = True) -> FastAPI:
    store, config = engine.store, engine.config
    accounts = Accounts(store, config.server.session_hours)
    throttle = Throttle()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if run_engine:
            await asyncio.to_thread(engine.start)
        yield
        if run_engine:
            await asyncio.to_thread(engine.stop)

    app = FastAPI(
        title="exe Phola", version=__version__, lifespan=lifespan,
        docs_url=None, redoc_url=None, openapi_url=None,
    )

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable) -> Response:
        if "transfer-encoding" in request.headers:
            return JSONResponse({"detail": "Content-Length is required"}, 411)
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > MAX_BODY:
            return JSONResponse({"detail": "Request is too large"}, 413)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.exception_handler(ActionError)
    async def refused(_: Request, exc: ActionError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, 409)

    # -- authentication ----------------------------------------------------------------

    def require(role: str) -> Callable[[Request], dict]:
        def dependency(request: Request) -> dict:
            session = accounts.session(request.cookies.get(COOKIE))
            if not session:
                raise HTTPException(401, "Sign in required")
            if request.method not in ("GET", "HEAD") and (
                request.headers.get("x-csrf-token") != session["csrf"]
            ):
                raise HTTPException(403, "Missing or invalid CSRF token")
            if ROLES.index(session["role"]) < ROLES.index(role):
                raise HTTPException(403, f"This needs the {role} role")
            return session

        return dependency

    def bearer(scope: str) -> Callable[[Request], str]:
        def dependency(request: Request) -> str:
            scheme, _, token = request.headers.get("authorization", "").partition(" ")
            name = accounts.check_token(token, scope) if scheme.lower() == "bearer" else None
            if not name:
                raise HTTPException(401, f"A token with the {scope} scope is required")
            return name

        return dependency

    Viewer = Annotated[dict, Depends(require("viewer"))]
    Analyst = Annotated[dict, Depends(require("analyst"))]
    Admin = Annotated[dict, Depends(require("admin"))]
    Days = Annotated[int, Query(ge=1, le=365)]

    @app.post("/api/v1/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict:
        ip = client_ip(request)
        if throttle.blocked(body.username, ip):
            raise HTTPException(429, "Too many attempts. Wait five minutes and try again.")
        token = accounts.login(body.username, body.password)
        if not token:
            throttle.fail(body.username, ip)
            store.audit("anonymous", "login.failed", username=body.username, ip=ip)
            raise HTTPException(401, "Username or password is incorrect")
        throttle.clear(body.username, ip)
        store.audit(body.username, "login.succeeded", ip=ip)
        response.set_cookie(
            COOKIE, token, max_age=config.server.session_hours * 3600, httponly=True,
            samesite="strict", secure=request.url.scheme == "https",
        )
        return {"ok": True}

    @app.post("/api/v1/logout")
    def logout(request: Request, response: Response, user: Viewer) -> dict:
        accounts.logout(request.cookies[COOKIE])
        store.audit(user["username"], "logout")
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @app.get("/api/v1/me")
    def me(user: Viewer) -> dict:
        return {
            **user, "demo": config.demo, "dry_run": engine.firewall.dry_run,
            "version": __version__,
        }

    # -- reading ------------------------------------------------------------------------

    @app.get("/api/v1/overview")
    def overview(user: Viewer) -> dict:
        day = engine.clock() - 86400

        def count(sql: str, *args: Any) -> int:
            return store.scalar(f"SELECT COUNT(*) FROM {sql}", args)

        return {
            "neutralized_24h": count(
                "actions WHERE kind IN ('block_ip','quarantine_file') AND finished>=? "
                "AND status IN ('active','succeeded','expired') AND dry_run=0", day),
            "simulated_24h": count("actions WHERE dry_run=1 AND finished>=?", day),
            "patched": count("vulnerabilities WHERE status='patched'"),
            "vulnerable": count("vulnerabilities WHERE status='open'"),
            "healed_24h": count(
                "actions WHERE kind IN ('heal_service','restore_file') AND finished>=? "
                "AND status='succeeded'", day),
            "awaiting_approval": count("actions WHERE status='proposed'"),
            "active_blocks": count(
                "actions WHERE kind='block_ip' AND status='active' AND expires>?", engine.clock()),
            "open_incidents": count(
                "incidents WHERE status IN ('open','awaiting_approval','responding','failed')"),
            "urgent": count(
                "incidents WHERE severity IN ('high','critical') "
                "AND status IN ('open','awaiting_approval','responding','failed')"),
            "services_down": count("services WHERE status='down'"),
            "engine_ok": engine.alive() or not run_engine,
        }

    @app.get("/api/v1/incidents")
    def incidents(
        user: Viewer,
        state: Literal["all", "active", "closed"] = "all",
        severity: Literal["low", "medium", "high", "critical"] | None = None,
        q: Annotated[str, Query(max_length=200)] = "",
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict:
        where, args = ["1=1"], []
        if state != "all":
            inside = "IN" if state == "active" else "NOT IN"
            where.append(f"status {inside} ('open','awaiting_approval','responding','failed')")
        if severity:
            where.append("severity=?")
            args.append(severity)
        if q:
            escaped = q.replace("\\", r"\\").replace("%", r"\%").replace("_", r"\_")
            where.append(
                r"(title || ' ' || COALESCE(ip,'') || ' ' || COALESCE(target,'') || ' ' || rule)"
                r" LIKE ? ESCAPE '\'"
            )
            args.append(f"%{escaped}%")
        clause = " AND ".join(where)
        rows = store.all(
            "SELECT id,created,updated,rule,title,severity,source,ip,target,count,status,note "
            f"FROM incidents WHERE {clause} ORDER BY updated DESC, id DESC LIMIT ? OFFSET ?",
            (*args, limit, offset),
        )
        total = store.scalar(f"SELECT COUNT(*) FROM incidents WHERE {clause}", tuple(args))
        return {"items": rows, "total": total}

    def _action(row: dict) -> dict:
        return {**row, "params": json.loads(row["params"]), "result": None}

    @app.get("/api/v1/incidents/{incident_id}")
    def incident(incident_id: int, user: Viewer) -> dict:
        row = store.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if not row:
            raise HTTPException(404, "Incident not found")
        row["evidence"] = json.loads(row["evidence"])
        row["actions"] = [
            _action(a) for a in store.all(
                "SELECT * FROM actions WHERE incident_id=? ORDER BY id", (incident_id,)
            )
        ]
        return row

    @app.get("/api/v1/actions")
    def actions(
        user: Viewer,
        status: Literal["proposed", "active"] | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 100,
    ) -> list[dict]:
        return [
            _action(r) for r in store.all(
                "SELECT a.*, i.title, i.severity FROM actions a "
                "LEFT JOIN incidents i ON i.id=a.incident_id "
                "WHERE ? IS NULL OR a.status=? ORDER BY a.id DESC LIMIT ?",
                (status, status, limit),
            )
        ]

    @app.get("/api/v1/traffic")
    def traffic(user: Viewer, minutes: Annotated[int, Query(ge=1, le=1440)] = 10) -> dict:
        return {
            "bucket_seconds": config.anomaly.bucket_seconds,
            "points": store.all(
                "SELECT * FROM traffic WHERE ts>=? ORDER BY ts",
                (int(engine.clock() - minutes * 60),),
            ),
        }

    @app.get("/api/v1/services")
    def services(user: Viewer) -> list[dict]:
        saved = {r["name"]: r for r in store.all("SELECT * FROM services")}
        return [
            {
                "name": s.name, "type": s.type, "healable": s.heal is not None,
                **(saved.get(s.name) or {"status": "pending", "detail": "Not checked yet",
                                         "latency_ms": None, "checked": None, "failures": 0}),
            }
            for s in config.services
        ]

    @app.get("/api/v1/host")
    def host(user: Viewer) -> dict:
        return {
            "cpu": psutil.cpu_percent(interval=None),
            "memory": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage(str(config.data_dir)).percent,
        }

    @app.get("/api/v1/vulnerabilities")
    def vulnerabilities(user: Viewer) -> dict:
        return {
            "configured": engine.scanner.enabled,
            "last_scan": store.get_kv("vulnerability_scan"),
            "items": store.all(
                "SELECT * FROM vulnerabilities ORDER BY status, CASE severity "
                "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
                "package LIMIT 500"
            ),
        }

    @app.get("/api/v1/reports/summary")
    def report_summary(user: Viewer, days: Days = 7) -> dict:
        return report.build(store, days, engine.clock())

    @app.get("/api/v1/reports/incidents.csv")
    def report_csv(user: Viewer, days: Days = 7) -> PlainTextResponse:
        return PlainTextResponse(
            report.incidents_csv(store, days, engine.clock()), media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="phola-incidents-{days}d.csv"'},
        )

    @app.get("/api/v1/reports/print")
    def report_print(user: Viewer, days: Days = 7) -> HTMLResponse:
        return HTMLResponse(report.printable(report.build(store, days, engine.clock())))

    # -- acting ---------------------------------------------------------------------------

    def _decide(action_id: int, approve: bool, user: dict) -> dict:
        try:
            engine.responder.decide(action_id, approve, user["username"])
        except KeyError:
            raise HTTPException(404, "Action not found") from None
        return {"ok": True}

    @app.post("/api/v1/actions/{action_id}/approve")
    def approve(action_id: int, user: Analyst) -> dict:
        return _decide(action_id, True, user)

    @app.post("/api/v1/actions/{action_id}/reject")
    def reject(action_id: int, user: Analyst) -> dict:
        return _decide(action_id, False, user)

    @app.post("/api/v1/actions/{action_id}/revert")
    def revert(action_id: int, user: Analyst) -> dict:
        try:
            engine.responder.revert(action_id, user["username"])
        except KeyError:
            raise HTTPException(404, "Action not found") from None
        except (RuntimeError, OSError) as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"ok": True}

    @app.post("/api/v1/incidents/{incident_id}/dismiss")
    def dismiss(incident_id: int, user: Analyst) -> dict:
        with store.tx():
            if store.scalar(
                "SELECT 1 FROM actions WHERE incident_id=? AND status IN "
                "('approved','running','active')", (incident_id,),
            ):
                raise ActionError("Undo the active response before dismissing this incident")
            changed = store.run(
                "UPDATE incidents SET status='dismissed', updated=?, note=? WHERE id=? "
                "AND status IN ('open','awaiting_approval','failed','blocked','dry_run','responding')",
                (engine.clock(), f"Dismissed by {user['username']}", incident_id),
            )
            if not changed:
                raise HTTPException(404, "No open incident with that number")
            store.run(
                "UPDATE actions SET status='rejected', decided_by=? "
                "WHERE incident_id=? AND status='proposed'", (user["username"], incident_id),
            )
            store.audit(user["username"], "incident.dismissed", incident=incident_id)
        engine.bus.publish("incidents")
        return {"ok": True}

    @app.post("/api/v1/blocks", status_code=202)
    def block(body: BlockBody, user: Analyst) -> dict:
        action_id = engine.responder.manual_block(
            body.ip, body.seconds, body.reason, user["username"]
        )
        return {"action": action_id}

    @app.post("/api/v1/scan", status_code=202)
    def scan(user: Analyst) -> dict:
        if not engine.scanner.enabled:
            raise ActionError("No dependency manifests are configured")
        engine.request_scan()
        store.audit(user["username"], "scan.requested")
        return {"ok": True}

    # -- administration ----------------------------------------------------------------------

    @app.get("/api/v1/settings")
    def settings(user: Viewer) -> dict:
        return {
            "modes": engine.responder.modes(),
            "firewall": config.firewall.model_dump(),
            "rules": [
                {"id": r.id, "title": r.title, "severity": r.severity, "kind": r.kind,
                 "threshold": r.threshold, "window": r.window, "mitre": r.mitre}
                for r in engine.rules
            ],
            "sources": [{"name": s.name, "format": s.format} for s in config.sources],
            "integrity": {
                "paths": [str(p) for p in config.integrity.paths],
                "files": store.scalar("SELECT COUNT(*) FROM baseline"),
                "baseline_at": store.get_kv("baseline_at"),
            },
        }

    @app.put("/api/v1/settings/modes")
    def set_modes(body: ModesBody, user: Admin) -> dict:
        engine.responder.set_modes(dict(body.modes), user["username"])
        return engine.responder.modes()

    @app.post("/api/v1/baseline")
    def accept_baseline(user: Admin) -> dict:
        if not engine.integrity.enabled:
            raise ActionError("No paths are configured for integrity monitoring")
        return {"files": engine.accept_baseline(user["username"])}

    @app.get("/api/v1/audit")
    def audit(user: Admin, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict:
        intact, checked, bad = store.verify_audit()
        rows = store.all(
            "SELECT id,ts,actor,event,detail FROM audit ORDER BY id DESC LIMIT ?", (limit,)
        )
        return {"intact": intact, "checked": checked, "first_bad": bad, "items": rows}

    # -- machines ------------------------------------------------------------------------------

    @app.post("/api/v1/ingest")
    def ingest(body: IngestBody, token: Annotated[str, Depends(bearer("ingest"))]) -> dict:
        accepted = engine.process_lines(body.format, body.lines, f"{token}/{body.source}")
        return {"accepted": accepted, "ignored": len(body.lines) - accepted}

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        healthy = engine.alive() or not run_engine
        return JSONResponse({"status": "ok" if healthy else "failing"}, 200 if healthy else 503)

    @app.get("/metrics")
    def metrics(token: Annotated[str, Depends(bearer("metrics"))]) -> PlainTextResponse:
        def label(value: str) -> str:
            return value.replace("\\", r"\\").replace('"', r"\"").replace("\n", r"\n")

        lines = ["# TYPE phola_incidents gauge"]
        for r in store.all(
            "SELECT severity, status, COUNT(*) AS n FROM incidents GROUP BY severity, status"
        ):
            lines.append(
                f'phola_incidents{{severity="{r["severity"]}",status="{r["status"]}"}} {r["n"]}'
            )
        lines.append("# TYPE phola_actions gauge")
        for r in store.all("SELECT kind, status, COUNT(*) AS n FROM actions GROUP BY kind, status"):
            lines.append(f'phola_actions{{kind="{r["kind"]}",status="{r["status"]}"}} {r["n"]}')
        lines.append("# TYPE phola_service_up gauge")
        for r in store.all("SELECT name, status FROM services"):
            up = int(r["status"] != "down")
            lines.append(f'phola_service_up{{service="{label(r["name"])}"}} {up}')
        lines.append("# TYPE phola_open_vulnerabilities gauge")
        total = store.scalar("SELECT COUNT(*) FROM vulnerabilities WHERE status='open'")
        lines.append(f"phola_open_vulnerabilities {total}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    # -- live updates --------------------------------------------------------------------------

    @app.get("/api/v1/stream")
    async def stream(request: Request, user: Viewer) -> StreamingResponse:
        token = request.cookies.get(COOKIE)

        async def feed() -> AsyncIterator[str]:
            subscriber = engine.bus.subscribe()
            idle = 0
            try:
                yield "retry: 3000\n\n"
                while not await request.is_disconnected():
                    topics = set()
                    while True:
                        try:
                            topics.add(subscriber.get_nowait())
                        except queue.Empty:
                            break
                    idle += 1
                    if topics:
                        yield f"data: {json.dumps(sorted(topics))}\n\n"
                    if idle % 20 == 0:
                        if not accounts.session(token):
                            return  # signed out or expired
                        yield ": keep-alive\n\n"
                    await asyncio.sleep(1)
            finally:
                engine.bus.unsubscribe(subscriber)

        return StreamingResponse(
            feed(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
        )

    web = resources.files("phola").joinpath("web")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(str(web.joinpath("index.html")), headers={"Cache-Control": "no-cache"})

    app.mount("/static", StaticFiles(directory=str(web)), name="static")
    return app
