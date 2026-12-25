# Configuration

The file is YAML, by default `/etc/phola/phola.yaml`. Use `phola -c FILE` for another path. Unknown
keys are errors. Run `phola check` after each edit, then restart the service.

## General

| Key | Default | Meaning |
|---|---|---|
| `data_dir` | `/var/lib/phola` | Database, golden copies and quarantine. Keep it private. |
| `retention_days` | `90` | How long incidents and traffic are kept. The audit log is never trimmed. |
| `rules_files` | `[]` | Extra rule files. See [detection rules](detection-rules.md). |
| `disabled_rules` | `[]` | Rule ids to switch off. |

## `server`

| Key | Default | Meaning |
|---|---|---|
| `host`, `port` | `127.0.0.1`, `8443` | Listening address. |
| `tls_cert`, `tls_key` | none | Serve HTTPS directly. |
| `trusted_proxies` | `[]` | Proxies whose `X-Forwarded-*` headers are believed. Leave empty without a proxy. |
| `session_hours` | `12` | Dashboard session length. |

## `sources`

A list of `{name, path, format, from_start}`. `format` is `access` (common or combined log
format), `sshd` or `json` (one object per line, with the address in `ip` or `remote_addr`). A new
file is read from its end unless `from_start` is true.

If a proxy or CDN is in front of the web server, its log must record the real client address (for
nginx, the `realip` module). Otherwise Phola would see the proxy as the attacker. Add proxy
ranges to `never_block` as well.

## `firewall`

| Key | Default | Meaning |
|---|---|---|
| `backend` | `dry-run` | `dry-run` or `nftables`. |
| `block_seconds` | `3600` | Length of an automatic block. |
| `max_auto_blocks_per_hour` | `100` | Beyond this, blocks wait for approval. |
| `never_block` | private ranges | Networks that are never blocked. Your list replaces the default. |

## `response`

`default_mode` and `modes` accept `observe`, `approve` or `auto`. The keys of `modes` are
`block_ip`, `quarantine_file`, `restore_file`, `heal_service` and `patch_dependency`. An
administrator can change modes in the dashboard; those choices are stored and take priority over
this file. Undecided proposals expire after `proposal_ttl_hours` (24).

## `services`

```yaml
services:
  - name: Website
    type: http                 # http, tcp or command
    url: http://127.0.0.1:8080/health
    expect_status: 200
    interval_seconds: 15
    timeout_seconds: 5
    failures: 3                # failed checks in a row before it counts as down
    heal:
      command: [systemctl, restart, website.service]   # a list; no shell is involved
      timeout_seconds: 60
      verify_seconds: 30       # the check must pass within this time
      max_attempts: 3          # automatic attempts per window; then a person decides
      window_minutes: 30
```

A `tcp` check takes `host` and `port`. A `command` check takes `command` and passes on exit code 0.

## `integrity`

| Key | Default | Meaning |
|---|---|---|
| `paths` | `[]` | Files or folders to watch. Symbolic links are not followed. |
| `exclude` | `[]` | Glob patterns on the full path, such as `"*/cache/*"`. |
| `interval_seconds` | `60` | Time between scans. |
| `max_file_mb` | `20` | Larger files are hashed but cannot be restored or quarantined. |
| `malware_hashes` | none | Text file with one SHA-256 per line. |

The first run trusts the files it finds, except those that match a malware signature. After each
planned deployment, choose **Trust current files** in Settings. Exclude upload and cache folders,
or every new file raises an alert.

## `vulnerabilities`

| Key | Default | Meaning |
|---|---|---|
| `manifests` | `[]` | `requirements.txt` files or `package-lock.json`. |
| `interval_hours` | `24` | Time between scans. |
| `api_url` | `https://api.osv.dev` | OSV-compatible service. Package names and versions are sent to it. |
| `post_patch_command` | none | Installs the new version. If it fails, the pin is put back. |
| `post_patch_timeout_seconds` | `600` | Limit for that command. |

Only exact pins (`name==1.2.3`) are scanned in requirements files. Pins with hashes are not
supported. Without `post_patch_command`, Phola changes the file only, and you must redeploy.

## `anomaly`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Detect request spikes. |
| `bucket_seconds` | `10` | Length of one measurement, also used by the traffic chart. |
| `warmup_buckets` | `30` | Measurements to learn from before alerting. The baseline restarts with the process. |
| `threshold_sigma` | `4.0` | Distance from normal that counts as a spike. |
| `minimum_requests` | `50` | Smaller measurements never alert. |

## `webhooks`

```yaml
webhooks:
  - url_env: PHOLA_WEBHOOK_URL         # environment variable holding the URL
    secret_env: PHOLA_WEBHOOK_SECRET   # optional; signs each request
    format: json                       # or slack
    min_severity: high
```

With a secret, each request carries `X-Phola-Signature: sha256=<HMAC-SHA256 of the body>`. Compare
it in constant time. Phola sends `incident.created` and `action.failed`, and tries three times.
