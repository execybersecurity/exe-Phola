# exe Phola

exe Phola is a self-healing security platform for Linux servers. It reads your logs, files, services
and dependencies, detects attacks and failures, and then repairs them: it blocks the attacker,
restores the altered file, restarts the dead service or patches the vulnerable package. It checks
that each repair worked before it calls anything healed.

By default a person approves every action. You can let Phola act alone, one type of action at a time.

![The exe Phola dashboard, showing live traffic, service health and a file waiting for quarantine approval](docs/images/dashboard.png)

## Try it in two minutes

You need Python 3.11 or later on Linux.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install .
phola demo
```

Open the address it prints and sign in with the password it generates. The demo runs the real
engine in a temporary folder: it writes attack traffic to a log, defaces a web page, drops a web
shell and kills a small web service, and you watch Phola respond. The firewall stays in dry-run
mode, so the demo does not change your system.

## What it does

| Watches | Detects | Can respond by |
|---|---|---|
| Web access logs (nginx, Apache) | SQL injection, path traversal, command injection, XSS, Log4Shell, scanners, secret probing, login brute force, content enumeration | Blocking the address |
| SSH logs | Brute force, and a successful login that follows it | Blocking the address |
| Request volume | Spikes against a learned baseline | Blocking a dominant client |
| Files you choose | Changed, deleted and unexpected files, web shells, known malware hashes | Restoring the trusted copy, or quarantine |
| Services (HTTP, TCP or a command) | Repeated failed checks | Running your restart command, then checking recovery |
| `requirements.txt` and `package-lock.json` | Known vulnerabilities from OSV.dev | Raising a Python pin, installing, then rescanning (npm is report only) |

You also get a live dashboard, three user roles, a tamper-evident audit log, signed webhooks and
Slack alerts, CSV and printable reports, Prometheus metrics, and an API to send logs from other servers.

## How it stays safe

Software that can block traffic and replace files can also cause an outage, so Phola has limits:

- **Dry run first.** The firewall only records decisions until you set `backend: nftables`.
- **Three modes per action.** Observe only, ask for approval (the default), or act automatically.
- **Protected addresses.** Loopback and link-local addresses are never blocked, nor are the ranges in `never_block`.
- **Circuit breakers.** Too many automatic blocks or restarts, and Phola stops and asks a person.
- **Undo.** Blocks expire. Blocks, quarantines and file restores can be reversed from the dashboard.
- **Honest status.** "Healed" means a health check passed. "Patched" means a rescan came back clean.

## Install on a server

```bash
sudo python3 -m venv /opt/phola
sudo /opt/phola/bin/pip install .
sudo /opt/phola/bin/phola init          # writes /etc/phola/phola.yaml
sudoedit /etc/phola/phola.yaml
sudo /opt/phola/bin/phola check
```

Then follow [docs/deployment.md](docs/deployment.md) for the service account, systemd unit, HTTPS
proxy and Docker option. Test the rules against your own traffic before you block anything:

```bash
phola test-rules /var/log/nginx/access.log
```

## Documentation

- [Architecture](docs/architecture.md): how detection becomes a verified repair
- [Configuration](docs/configuration.md): every setting
- [Deployment](docs/deployment.md): systemd, Docker, HTTPS, going live step by step
- [Detection rules](docs/detection-rules.md): write and test your own
- [API](docs/api.md): endpoints, tokens, sending logs, metrics
- [Threat model](docs/threat-model.md): what Phola protects against, and what it does not
- [Runbook](docs/runbook.md): locked out, false alarms, failed repairs, backups

## Known limits

- One server process with SQLite. There is no clustering.
- Detection reads logs, so the first malicious request has already reached your application. Phola is not an inline web application firewall.
- Rules and statistics drive detection. There is no machine-learning model.
- Blocking and file repair act on the machine Phola runs on, even when logs come from elsewhere.

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Licence

Proprietary. Copyright 2026 .exe Cybersecurity Solutions (PTY) LTD. See [LICENSE](LICENSE).
"# exe-Phola" 
