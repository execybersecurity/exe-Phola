"""Period reports as data, CSV and a printable page."""

from __future__ import annotations

import csv
import io
import time
from html import escape

from phola.store import Store


def build(store: Store, days: int, now: float) -> dict:
    since = now - days * 86400

    def group(column: str, where: str = "", limit: int = 20) -> list[dict]:
        return store.all(  # column and where are constants below, never user input
            f"SELECT {column} AS label, COUNT(*) AS count FROM incidents "
            f"WHERE created>=? {where} GROUP BY {column} ORDER BY count DESC LIMIT {limit}",
            (since,),
        )

    times = [
        r["seconds"] for r in store.all(
            "SELECT MIN(a.finished) - i.created AS seconds FROM incidents i "
            "JOIN actions a ON a.incident_id=i.id WHERE i.created>=? AND a.finished IS NOT NULL "
            "AND a.status IN ('active','succeeded','expired') GROUP BY i.id ORDER BY seconds",
            (since,),
        )
    ]
    return {
        "days": days,
        "from": since,
        "to": now,
        "incidents": store.scalar("SELECT COUNT(*) FROM incidents WHERE created>=?", (since,)),
        "median_response_seconds": times[len(times) // 2] if times else None,
        "by_severity": group("severity"),
        "by_status": group("status"),
        "top_rules": group("title", limit=10),
        "top_sources": group("ip", "AND ip IS NOT NULL", limit=10),
        "actions": store.all(
            "SELECT kind AS label, SUM(status IN ('active','succeeded','expired') "
            "AND finished IS NOT NULL) AS succeeded, SUM(status='failed') AS failed, "
            "SUM(status='rejected') AS rejected FROM actions WHERE created>=? GROUP BY kind",
            (since,),
        ),
    }


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def incidents_csv(store: Store, days: int, now: float) -> str:
    columns = ("id", "created", "updated", "severity", "status", "title", "rule", "mitre",
               "source", "ip", "target", "count", "note")
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(columns)
    for row in store.all(
        "SELECT * FROM incidents WHERE created>=? ORDER BY id", (now - days * 86400,)
    ):
        row["created"], row["updated"] = _iso(row["created"]), _iso(row["updated"])
        writer.writerow([_cell(row[c]) for c in columns])
    return output.getvalue()


def _cell(value: object) -> object:
    """Stop spreadsheets from running attacker-supplied text as a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def printable(data: dict) -> str:
    def table(title: str, rows: list[dict], columns: tuple[str, ...]) -> str:
        head = "".join(
            f"<th>{'' if c == 'label' else c.capitalize()}</th>" for c in columns
        )
        body = "".join(
            "<tr>" + "".join(f"<td>{escape(str(r[c]))}</td>" for c in columns) + "</tr>"
            for r in rows
        ) or f"<tr><td colspan={len(columns)}>None in this period</td></tr>"
        return f"<h2>{title}</h2><table><tr>{head}</tr>{body}</table>"

    median = data["median_response_seconds"]
    counted = ("label", "count")
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<title>exe Phola security report</title><link rel="stylesheet" href="/static/report.css">
<h1>exe Phola security report</h1>
<p>{_iso(data['from'])} to {_iso(data['to'])}</p>
<p><strong>{data['incidents']}</strong> incidents. Median time from detection to completed response:
<strong>{'no responses yet' if median is None else f'{median:.1f} seconds'}</strong>.</p>
{table('Incidents by severity', data['by_severity'], counted)}
{table('Incidents by status', data['by_status'], counted)}
{table('Most frequent detections', data['top_rules'], counted)}
{table('Most active addresses', data['top_sources'], counted)}
{table('Response actions', data['actions'], ('label', 'succeeded', 'failed', 'rejected'))}
</html>"""
