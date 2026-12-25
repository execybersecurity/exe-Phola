# Detection rules

The built-in rules are in [`default.yaml`](../src/phola/rules/default.yaml). Add files with
`rules_files`. A rule with an existing id replaces it, which is how you tune a built-in rule.

```yaml
- id: admin-denied
  title: Repeated denied access to the admin area
  severity: high            # low, medium, high or critical
  kind: web                 # web, auth or json
  match:                    # every pattern must match (Python regular expressions)
    path: ^/admin
    status: ^403$
  threshold: 10             # matches needed...
  window: 120               # ...within this many seconds, per address
  respond: block_ip         # leave out to alert only
  mitre: T1190              # optional MITRE ATT&CK technique
```

| Kind | Fields |
|---|---|
| `web` | `method`, `path` and `target` (URL-decoded), `status`, `agent`, `referer` |
| `auth` | `outcome` (`success` or `failure`), `user`, `method` |
| `json` | Every top-level text, number or true/false value |

Two options cover patterns that a simple count misses:

- `distinct: path` counts different values of a field, so 40 different missing pages match but one page refreshed 40 times does not.
- `after: other-rule` with `within: 3600` matches only if the same address triggered the other rule recently.

## Test before you deploy

```bash
phola -c /etc/phola/phola.yaml check
phola -c /etc/phola/phola.yaml test-rules /var/log/nginx/access.log
phola -c /etc/phola/phola.yaml test-rules /var/log/auth.log --format sshd
```

The replay takes no action. It treats the whole file as one moment, so threshold rules match more
often than they will live.

## Writing safe patterns

Attackers control the text you match. Use bounded repeats such as `{0,20}`, avoid nested repeats
such as `(a+)+`, and anchor short fields with `^` and `$`. Lines are cut at 8,192 characters.
