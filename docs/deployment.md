# Deployment

## Go live in stages

1. **Observe.** Install with the dry-run firewall. Run `aegis test-rules` on a week of real logs.
2. **Approve.** Leave modes on `approve` for a week or two. Reject or dismiss what is wrong, then tune the rules.
3. **Enforce.** Add your office, VPN, proxy and monitoring addresses to `never_block`. Set `backend: nftables`.
4. **Automate.** Switch single actions to `auto`, starting with the ones you always approve.

Keep a second way into the server, such as a provider console, before stage 3.

## systemd

```bash
sudo useradd --system --home /var/lib/aegis --shell /usr/sbin/nologin aegis
sudo usermod -aG adm aegis                       # read logs on Debian and Ubuntu
sudo python3 -m venv /opt/aegis
sudo /opt/aegis/bin/pip install .
sudo /opt/aegis/bin/aegis init
sudo chown root:aegis /etc/aegis/aegis.yaml
sudo install -d -o aegis -g aegis -m 700 /var/lib/aegis
sudo -u aegis /opt/aegis/bin/aegis user add admin --role admin
sudo cp deploy/aegis.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aegis
```

The service runs without root and holds one capability, `CAP_NET_ADMIN`, for nftables. Two features need more access:

- **File repair.** Give the `aegis` user write access to the watched folder, and add a drop-in with `ReadWritePaths=/var/www/html`. Files that Aegis restores are then owned by `aegis`, because only root can assign another owner. Check that your web server can still read them.
- **Restarting services.** Copy [`deploy/50-aegis.rules`](../deploy/50-aegis.rules) to `/etc/polkit-1/rules.d/` and list the exact units.

Put webhook variables in `/etc/aegis/aegis.env`, readable by root only.

## HTTPS

Keep Aegis on loopback behind a proxy. [`deploy/nginx.conf`](../deploy/nginx.conf) is a starting
point; it also keeps the live stream unbuffered. Set `trusted_proxies: [127.0.0.1]` so that session
cookies are marked secure and login throttling sees real addresses. Restrict the site to your VPN or office if you can.

## Docker

```bash
mkdir -p config && cp src/aegis/aegis.example.yaml config/aegis.yaml
docker compose build
docker compose run --rm aegis user add admin --role admin
docker compose up -d
```

The container uses the host network and `NET_ADMIN`, because it must change the host's firewall.
It cannot restart host services. Mount any folder it should repair with write access.

## Upgrades and backups

Back up `data_dir` and `/etc/aegis`. With the service running, copy the database safely with
`sqlite3 /var/lib/aegis/aegis.db ".backup /path/aegis.db"`. Upgrade with
`/opt/aegis/bin/pip install --upgrade .`, then `aegis check` and a restart.
