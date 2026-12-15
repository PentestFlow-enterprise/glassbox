"""Differentiate agent activity by **target** (host/asset-centric grouping).

Each command already carries a parsed ``target``; this module normalizes it to a
canonical host, gives it a **type** (web / ipv4 / cidr / loopback / host), and
aggregates per-target history (commands, phases, findings, severity, sessions,
first/last seen). See docs/TARGET_MODEL.md for the research behind the model.

Pure and dependency-free. The audit log stays the source of truth — these aggregates
are derived from it, so nothing new is persisted.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

from glassbox.interpreter import SEV_RANK
from glassbox.schema import CommandRecord

_CIDR_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")


def normalize_target(raw: str) -> str:
    """Reduce a target (URL / host:port / user@host / path) to a bare host key."""
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("@", 1)[-1]  # drop path/query/userinfo
    # strip a trailing :port on an IPv4/hostname (leave bracketed IPv6 alone)
    if not raw.startswith("[") and raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    return raw.lower().rstrip(".")


def classify_target(raw: str) -> str:
    """Classify a target into a coarse type the operator can scan at a glance."""
    raw = (raw or "").strip()
    if not raw:
        return "unknown"
    body = raw.split("://", 1)[1] if "://" in raw else raw
    core = body.split("/", 1)[0].split("@", 1)[-1].split("?", 1)[0]  # host[:port] or a.b.c.d/nn
    host = normalize_target(raw)
    # a CIDR block keeps its /nn, so test the pre-normalization core
    if _CIDR_RE.match(core) or _CIDR_RE.match(body):
        return "cidr"
    if host in ("localhost", "::1") or host.startswith("127."):
        return "loopback"
    if raw.lower().startswith(("http://", "https://")):
        return "web"
    try:
        ipaddress.ip_address(host)
        return "ipv4" if "." in host else "ipv6"
    except ValueError:
        pass
    return "host" if "." in host else "unknown"


def build_targets(records: Iterable[CommandRecord]) -> list[dict[str, Any]]:
    """Aggregate per-target history, sorted worst-severity then most-active first."""
    by: dict[str, dict[str, Any]] = {}
    for r in records:
        raw = r.parsed.target if r.parsed else ""
        host = normalize_target(raw or "")
        if not host:
            continue
        g = by.get(host)
        if g is None:
            g = by[host] = {
                "host": host, "type": classify_target(raw or ""), "raw": raw,
                "commands": 0, "phases": set(), "findings": 0, "worst": "info",
                "sessions": set(), "blocked": 0, "first": r.ts, "last": r.ts,
            }
        g["commands"] += 1
        if r.phase:
            g["phases"].add(r.phase)
        if r.session:
            g["sessions"].add(r.session)
        if r.approval == "blocked":
            g["blocked"] += 1
        for f in (r.findings or []):
            g["findings"] += 1
            if SEV_RANK.get(f.get("severity", "info"), 0) > SEV_RANK.get(g["worst"], 0):
                g["worst"] = f.get("severity", "info")
        g["last"] = r.ts

    out: list[dict[str, Any]] = []
    for g in by.values():
        g["phases"] = sorted(g["phases"])
        g["sessions"] = len(g["sessions"])
        out.append(g)
    out.sort(key=lambda g: (-SEV_RANK.get(g["worst"], 0), -g["commands"]))
    return out
