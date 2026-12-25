# Runbook

## I blocked myself

From a console or another address, unblock yourself in **Blocked addresses**. If you cannot reach the dashboard:

```bash
sudo nft delete element inet aegis blocked4 '{ 203.0.113.9 }'   # blocked6 for IPv6
sudo nft delete table inet aegis                                # or remove every block
```

Blocks that are still active return when Aegis restarts, so also undo them in the dashboard. Then add your address to `never_block`.

## Too many false alarms

Open the incident and read the evidence. **Dismiss as false alarm** silences that rule and address
for 24 hours. For a lasting fix, override the rule in your own file or add it to `disabled_rules`.

## "Response failed"

The incident note has the reason.

| Note | Check |
|---|---|
| Could not run nft, or operation not permitted | nftables is installed and the service has `CAP_NET_ADMIN` |
| Heal command failed | Run the command as the `aegis` user; check the polkit rule |
| Heal command ran, but the service is still failing | The service's own logs; a longer `verify_seconds` |
| Automatic healing paused | The service keeps failing. Fix the cause, then approve one more attempt |
| Permission denied on a file | Folder permissions and `ReadWritePaths` |
| Golden copy is corrupt | Treat it as a possible compromise and restore from your backup |

## A planned deployment

Deploy, check the site, then choose **Trust current files** in Settings. If `restore_file` is on
`auto`, set it to `observe` before you deploy, or Aegis will undo your release.

## The dashboard says "Protection has stopped"

```bash
systemctl status aegis
journalctl -u aegis -n 100
```

## A lost password

```bash
sudo -u aegis /opt/aegis/bin/aegis user add NAME --role admin
```

This resets the password and ends that user's sessions.

## Verify the audit log

```bash
sudo -u aegis /opt/aegis/bin/aegis verify-audit     # exit code 2 means it was altered
```
