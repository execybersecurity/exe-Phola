# Contributing

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && pytest
```

- Work on a branch and open a pull request. CI must pass.
- Add a test for each behaviour change. Bug fixes start with a test that fails.
- A new detection rule needs attack examples that match and ordinary requests that do not.
- Never interpolate log data into SQL, shell commands or HTML.
- Keep new response actions reversible, or say clearly in the interface that they are not.
- Update `docs/` and `CHANGELOG.md` in the same pull request.

The firewall test changes the host's nftables, so run it on a disposable machine:

```bash
sudo env "PATH=$PATH" AEGIS_TEST_NFTABLES=1 python -m pytest tests/test_nftables.py
```

Test files must not contain complete malware samples or the EICAR string. Build them from fragments,
as `tests/test_healing.py` does, so antivirus software leaves the repository alone.
