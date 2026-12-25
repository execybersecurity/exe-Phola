# Threat model

## What Phola defends

A Linux server and its web applications, against remote attackers who probe, guess passwords, alter
files or knock services over, and against ordinary failures that look the same to users.

## Attacks on Phola itself

| Threat | Defence |
|---|---|
| Forged log text that makes Phola block a victim | Anchored parsers take the address that the daemon wrote; `never_block`; an hourly block limit |
| Script injection through log data shown in the dashboard | The dashboard inserts text only, and a strict content security policy allows no inline script |
| Command injection through addresses or file names | Addresses are parsed and rewritten; commands are fixed lists from the configuration, run without a shell |
| Slow regular expressions | Bounded patterns and an 8,192-character limit |
| Memory exhaustion from many source addresses | Fixed limits on tracked addresses |
| Redirecting a file repair with symbolic links | No link is followed, and the parent folder is resolved again before writing |
| Password guessing | scrypt hashing, throttling per user and per address |
| Cross-site requests | Strict same-site cookies and a CSRF token |
| Formula injection in CSV exports | Risky cells are prefixed |
| Hiding an operator's action | Every decision is in the hash-chained audit log |

## What it does not defend against

- **An attacker with root.** They can stop Phola or rewrite its database. The audit chain shows edits and deletions inside the log. It cannot show that the newest entries were cut off, or that the whole chain was rebuilt. Copy the log to another system for that.
- **The first request.** Phola reads logs, so it reacts after a request was handled.
- **Encoded or unusual payloads.** Request bodies are not in access logs, so attacks sent by POST are invisible.
- **Large distributed attacks.** Blocking addresses does not stop a flood that fills your connection. Use your provider's protection.
- **Attackers who share an address.** Blocking one user behind a mobile network or office blocks everyone behind it.
- **A compromised baseline.** Files that were already altered at first run are trusted, unless they match a signature.

Signatures cover common web shells only. Phola does not replace antivirus, patching, backups or a penetration test.

## Personal information

Phola stores IP addresses, usernames from logs and request lines, which can be personal information
under laws such as POPIA and GDPR. Set `retention_days` to what you can justify, and limit who has
an account. Audit entries are kept permanently and can contain IP addresses.
