# Architecture

Aegis is one Python process: a set of supervised worker threads, a SQLite database and a web server.

```mermaid
flowchart LR
  L[Log files] --> P[Parsers]
  I[Ingest API] --> P
  P --> R[Rule engine]
  P --> T[Traffic baseline]
  F[File integrity] --> N[Incidents]
  H[Health checks] --> N
  V[OSV scanner] --> N
  R --> N
  T --> N
  N --> M{Mode}
  M -- observe --> D[(SQLite)]
  M -- approve --> A[Person decides]
  M -- auto --> B{Limits}
  B -- limit reached --> A
  B -- within limits --> X[Execute]
  A --> X
  X --> C{Verify}
  C -- passed --> D
  C -- failed --> E[Alert a person]
```

## Modules

| Module | Responsibility |
|---|---|
| `sources.py` | Follows log files through rotation, truncation and restarts |
| `parsers.py` | Turns lines into events and validates addresses |
| `detection.py` | Rules: patterns, sliding windows, distinct counts, correlation |
| `anomaly.py` | Request-rate baseline and spike detection |
| `integrity.py` | Baseline, golden copies, quarantine |
| `health.py` | Service checks and command execution |
| `vulns.py` | Manifest parsing, OSV queries, pin updates |
| `firewall.py` | Dry-run and nftables backends, never-block policy |
| `responder.py` | The action lifecycle: propose, decide, execute, verify, undo, expire |
| `engine.py` | Incidents, worker supervision, live-update bus |
| `security.py` | Passwords, sessions, tokens, login throttling |
| `api.py` | HTTP API and dashboard hosting |
| `store.py` | Database schema, transactions, audit chain |

## Life of an action

```mermaid
stateDiagram-v2
  [*] --> proposed: approve mode
  [*] --> approved: auto mode
  proposed --> approved: person approves
  proposed --> rejected: person rejects
  proposed --> expired: no decision, or no longer needed
  approved --> running
  running --> active: block applied
  running --> succeeded: verified
  running --> failed
  active --> expired: time is up
  active --> reverted: person undoes
  succeeded --> reverted: file actions only
```

## Design decisions

**The database is the queue.** Executors pick up rows with status `approved`. An approval therefore
survives a crash. Actions that were running when the process died are marked failed, not repeated,
and active blocks are applied to the firewall again at start-up with the time they have left.

**Repeats become one incident.** The same rule and address within an hour adds to the open incident.
Problems with a file or service stay one incident until solved. A dismissed incident stays quiet for 24 hours.

**A person's "no" holds.** After a rejection or an undo, Aegis does not propose the same type of
action again for that incident.

**Fast and slow work are separate.** Blocks and file repairs have their own executor, so a service
that takes a minute to restart does not delay a block.

**Workers restart themselves.** A worker that crashes is logged and retried with increasing delays
up to one minute. `/healthz` returns 503 if a worker thread is gone.

**The traffic baseline resists poisoning.** It is an exponentially weighted mean and variance.
Spikes are clipped before they enter the baseline, so an attack does not quickly become normal.

## Performance

On a two-core development machine the parser and all built-in rules processed about 55,000 access-log lines a
second in one thread, before database writes. Measure your own workload before you rely on a figure.
