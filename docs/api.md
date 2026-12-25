# API

All paths start with `/api/v1` unless shown otherwise. Errors return `{"detail": "..."}`. Requests
are limited to 10 MB and need a `Content-Length` header.

## For machines: bearer tokens

```bash
phola token create edge-1 --scope ingest
phola token create prometheus --scope metrics
```

### Send logs from another server

```bash
curl https://phola.example/api/v1/ingest \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"source": "edge-1", "format": "sshd", "lines": ["..."]}'
# {"accepted": 1, "ignored": 0}
```

`format` is `access`, `sshd` or `json`. Send at most 5,000 lines per request, 8,192 characters each.
Whoever holds an ingest token can cause blocks, so give each sender its own token and revoke it if that server is compromised.

### Metrics

`GET /metrics` returns Prometheus text: `phola_incidents`, `phola_actions`, `phola_service_up` and
`phola_open_vulnerabilities`. `GET /healthz` needs no token and returns 200 or 503.

## For the dashboard: sessions

`POST /login` with `{"username", "password"}` sets a session cookie. `GET /me` returns the CSRF
token, which must be sent as `X-CSRF-Token` with every request that changes something.

| Method and path | Role | Purpose |
|---|---|---|
| `GET /me`, `POST /logout` | viewer | Session |
| `GET /overview`, `/traffic`, `/services`, `/host` | viewer | Dashboard data |
| `GET /incidents?state=&severity=&q=&limit=&offset=` | viewer | Search incidents |
| `GET /incidents/{id}` | viewer | Evidence and actions |
| `GET /actions?status=proposed` or `active` | viewer | Approvals and blocks |
| `GET /vulnerabilities`, `/settings` | viewer | Findings and configuration |
| `GET /reports/summary`, `/reports/incidents.csv`, `/reports/print` | viewer | Reports, with `?days=` |
| `GET /stream` | viewer | Server-sent events naming what changed |
| `POST /actions/{id}/approve`, `/reject`, `/revert` | analyst | Decide or undo |
| `POST /incidents/{id}/dismiss` | analyst | Mark a false alarm |
| `POST /blocks` | analyst | Block an address: `{"ip", "seconds", "reason"}` |
| `POST /scan` | analyst | Scan dependencies now |
| `PUT /settings/modes` | admin | `{"modes": {"block_ip": "auto"}}` |
| `POST /baseline` | admin | Trust the monitored files as they are |
| `GET /audit` | admin | Audit log and its verification |
