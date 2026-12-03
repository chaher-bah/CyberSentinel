"""Identical feature extraction for generated windows and live telemetry."""
import re

CLASSES = ["normal", "brute_force", "sqli", "port_scan"]
FEATURES = ["http_count", "login_failures", "login_successes", "distinct_ports",
            "sql_tokens", "special_characters", "max_query_length", "events_per_second"]
SQL = re.compile(r"\b(?:or|union|select|drop|insert|update|delete)\b", re.I)


def extract(events):
    http = [e for e in events if e["kind"] in ("login", "search")]
    queries = [e.get("query", "") for e in events if e["kind"] == "search"]
    duration = max(1.0, max((e["ts"] for e in events), default=0) - min((e["ts"] for e in events), default=0))
    return {
        "http_count": len(http),
        "login_failures": sum(e["kind"] == "login" and not e.get("success", False) for e in events),
        "login_successes": sum(e["kind"] == "login" and e.get("success", False) for e in events),
        "distinct_ports": len({e["port"] for e in events if e["kind"] == "syn"}),
        "sql_tokens": sum(len(SQL.findall(q)) for q in queries),
        "special_characters": sum(sum(q.count(c) for c in "'\";=-") for q in queries),
        "max_query_length": max(map(len, queries), default=0),
        "events_per_second": len(events) / duration,
    }


def rule_predict(f):
    if f["sql_tokens"] >= 2 and f["special_characters"] >= 2:
        return "sqli"
    if f["distinct_ports"] >= 8:
        return "port_scan"
    if f["login_failures"] >= 5:
        return "brute_force"
    return "normal"
