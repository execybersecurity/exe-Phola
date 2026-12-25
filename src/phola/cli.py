"""Command line interface."""

from __future__ import annotations

import argparse
import getpass
import logging
import secrets
import sys
import tempfile
import time
from importlib import resources
from pathlib import Path

import uvicorn
import yaml
from pydantic import ValidationError

from phola import __version__
from phola.api import create_app
from phola.config import Config, load_config
from phola.detection import RuleEngine, load_rules
from phola.engine import Engine
from phola.parsers import parse_line
from phola.security import ROLES, SCOPES, Accounts
from phola.store import Store

log = logging.getLogger("phola")
DEFAULT_CONFIG = "/etc/phola/phola.yaml"


def _open_store(config: Config) -> Store:
    config.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    return Store(config.data_dir / "phola.db")


def _run(config: Config, engine: Engine) -> None:
    server = config.server
    if server.host not in ("127.0.0.1", "::1", "localhost") and not server.tls_cert:
        log.warning(
            "Listening on %s without TLS. Put Phola behind an HTTPS proxy or set tls_cert.",
            server.host,
        )
    uvicorn.run(
        create_app(engine), host=server.host, port=server.port, log_level="warning",
        ssl_certfile=server.tls_cert, ssl_keyfile=server.tls_key, server_header=False,
        proxy_headers=bool(server.trusted_proxies), forwarded_allow_ips=server.trusted_proxies,
        timeout_graceful_shutdown=3,
    )


def cmd_serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _open_store(config)
    if not store.scalar("SELECT 1 FROM users"):
        print("No users yet. Create one first:\n"
              f"  phola -c {args.config} user add admin --role admin", file=sys.stderr)
        return 1
    engine = Engine(config, store)
    log.info("Phola %s on %s:%s, firewall %s", __version__, config.server.host,
             config.server.port, config.firewall.backend)
    _run(config, engine)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from phola.demo import Scenario, prepare

    with tempfile.TemporaryDirectory(prefix="phola-demo-") as directory:
        root = Path(directory)
        config = prepare(root, args.port)
        store = _open_store(config)
        password = secrets.token_urlsafe(12)
        Accounts(store).set_user("demo", password, "admin")
        print(f"\n  exe Phola demo: http://127.0.0.1:{args.port}\n  Username:   demo\n"
              f"  Password:   {password}\n\n  Simulated attacks begin after about 12 seconds. "
              "Press Ctrl+C to stop.\n", flush=True)
        scenario = Scenario(root)
        scenario.start()
        try:
            _run(config, Engine(config, store))
        finally:
            scenario.stop()
            store.close()
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.config)
    if target.exists():
        print(f"{target} already exists; leaving it alone", file=sys.stderr)
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        resources.files("phola").joinpath("phola.example.yaml").read_text("utf-8"), "utf-8"
    )
    target.chmod(0o640)
    print(f"Wrote {target}. Edit it, then run: phola -c {target} check")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    rules = load_rules(config.rules_files, config.disabled_rules)
    print(f"Configuration is valid. {len(rules)} rules, {len(config.sources)} log sources, "
          f"{len(config.services)} services, firewall {config.firewall.backend}.")
    missing = [
        str(p) for p in [*(s.path for s in config.sources), *config.integrity.paths,
                         *config.vulnerabilities.manifests] if not p.exists()
    ]
    for path in missing:
        print(f"warning: {path} does not exist or is not readable", file=sys.stderr)
    return 0


def cmd_test_rules(args: argparse.Namespace) -> int:
    """Replay a log without taking any action."""
    config = load_config(args.config) if Path(args.config).exists() else Config()
    engine = RuleEngine(load_rules(config.rules_files, config.disabled_rules))
    lines = matched = parsed = 0
    with open(args.file, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            lines += 1
            if not (event := parse_line(args.format, line, "replay")):
                continue
            parsed += 1
            for found in engine.process(event, 0):
                matched += 1
                print(f"line {lines}: [{found.severity}] {found.rule} {found.ip or ''}")
    print(f"{lines} lines, {parsed} understood, {matched} detections "
          "(time windows are ignored in a replay)")
    return 0


def cmd_user(args: argparse.Namespace) -> int:
    store = _open_store(load_config(args.config))
    accounts = Accounts(store)
    if args.action == "add":
        password = secrets.token_urlsafe(16) if args.generate else getpass.getpass("Password: ")
        if not args.generate and getpass.getpass("Repeat password: ") != password:
            raise ValueError("the passwords do not match")
        accounts.set_user(args.name, password, args.role)
        print(f"Saved {args.name} ({args.role})")
        if args.generate:
            print(f"Password: {password}")
    elif args.action == "remove":
        if not accounts.remove_user(args.name):
            raise ValueError(f"no user named {args.name!r}")
        print(f"Removed {args.name}")
    else:
        for row in store.all("SELECT username, role FROM users ORDER BY username"):
            print(f"{row['username']}\t{row['role']}")
    return 0


def cmd_token(args: argparse.Namespace) -> int:
    store = _open_store(load_config(args.config))
    accounts = Accounts(store)
    if args.action == "create":
        print(accounts.create_token(args.name, args.scope))
        print("Copy it now; it is not stored and cannot be shown again.", file=sys.stderr)
    elif args.action == "revoke":
        if not accounts.revoke_token(args.name):
            raise ValueError(f"no token named {args.name!r}")
        print(f"Revoked {args.name}")
    else:
        for row in store.all("SELECT name, scope, last_used FROM tokens ORDER BY name"):
            used = time.strftime("%Y-%m-%d %H:%M", time.localtime(row["last_used"])) \
                if row["last_used"] else "never"
            print(f"{row['name']}\t{row['scope']}\tlast used {used}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    intact, count, bad = _open_store(load_config(args.config)).verify_audit()
    if intact:
        print(f"Audit log intact: {count} entries verified")
        return 0
    print(f"AUDIT LOG ALTERED: entry {bad} does not match, {count} before it are good",
          file=sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="phola", description="Self-healing security platform")
    parser.add_argument("-c", "--config", default=DEFAULT_CONFIG, help="default: %(default)s")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="write a commented starter configuration")
    commands.add_parser("check", help="validate the configuration and rules")
    commands.add_parser("serve", help="run the engine and dashboard")
    demo = commands.add_parser("demo", help="try Phola with simulated attacks")
    demo.add_argument("--port", type=int, default=8443)
    test = commands.add_parser("test-rules", help="replay a log file without acting on it")
    test.add_argument("file")
    test.add_argument("--format", choices=("access", "sshd", "json"), default="access")

    user = commands.add_parser("user", help="manage dashboard users")
    actions = user.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="create a user, or reset one that exists")
    add.add_argument("name")
    add.add_argument("--role", choices=ROLES, default="viewer")
    add.add_argument("--generate", action="store_true", help="generate and print a password")
    actions.add_parser("remove").add_argument("name")
    actions.add_parser("list")

    token = commands.add_parser("token", help="manage API tokens")
    actions = token.add_subparsers(dest="action", required=True)
    create = actions.add_parser("create")
    create.add_argument("name")
    create.add_argument("--scope", choices=SCOPES, required=True)
    actions.add_parser("revoke").add_argument("name")
    actions.add_parser("list")

    commands.add_parser("verify-audit", help="check the audit log for tampering")
    return parser


COMMANDS = {
    "init": cmd_init, "check": cmd_check, "serve": cmd_serve, "demo": cmd_demo,
    "test-rules": cmd_test_rules, "user": cmd_user, "token": cmd_token,
    "verify-audit": cmd_audit,
}


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (OSError, ValueError, ValidationError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
