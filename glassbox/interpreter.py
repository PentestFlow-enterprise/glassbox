"""Interpret raw security-tool output into structured intel signals.

This is the heart of GlassBox: it turns the free-text output of a tool (the thing
a black-box agent or scanner just produced) into a list of **signals** a human can
read and a map can draw — open ports, discovered endpoints, tech fingerprint,
confirmed vulnerabilities, exposed secrets — each with a severity and a one-line
insight.

Pure and dependency-free. `interpret(tool, command, output, returncode)` ->
`List[Signal]`. Add a parser to `_TOOL_PARSERS` to teach GlassBox a new tool.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from glassbox import phases

Signal = Dict[str, Any]  # a plain dict so it JSON-serializes straight to the wire

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\([AB]|\x1b[=>]")
_SENSITIVE = ("admin", "backup", ".bak", ".git", "config", ".env", "phpmyadmin",
              "wp-admin", "password", "secret", "dump", ".sql")


def strip_ansi(s: str) -> str:
    return _ANSI.sub("", s or "").replace("\x1b", "")


def target_host(target: str) -> str:
    """Reduce a target (URL/host:port) to a bare host — used to label the node."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split("@", 1)[-1].split(":", 1)[0]
    return raw.strip().lower()


def _sig(stype: str, label: str, severity: str, insight: str, detail: str = "", **extra: Any) -> Signal:
    return {"type": stype, "label": label, "severity": severity,
            "insight": insight, "detail": detail, **extra}


def _is_sensitive(path: str) -> bool:
    low = path.lower()
    return any(tok in low for tok in _SENSITIVE)


# --- per-tool parsers -------------------------------------------------------

def _whatweb(out: str) -> List[Signal]:
    sig: List[Signal] = []
    m = re.search(r"HTTPServer\[([^\]]+)\]", out)
    server = m.group(1) if m else ""
    php = re.search(r"\bPHP\[([^\]]+)\]", out)
    title = re.search(r"Title\[([^\]]+)\]", out)
    stack = ", ".join(filter(None, [server, ("PHP " + php.group(1)) if php else ""]))
    if stack:
        eol = bool(re.search(r"Apache/2\.2|PHP[/ ]5\.", stack))
        sig.append(_sig("tech", "Web stack", "medium" if eol else "info",
                        f"Target runs {stack}" + (" — end-of-life, unpatched CVEs likely" if eol else ""),
                        detail=stack))
    if title:
        sig.append(_sig("info", f"Title: {title.group(1)}", "info",
                        f"Application identified as “{title.group(1)}”"))
    return sig


def _nmap(out: str) -> List[Signal]:
    sig: List[Signal] = []
    for m in re.finditer(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*\S))?", out, re.M):
        port, proto, svc, ver = m.group(1), m.group(2), m.group(3), (m.group(4) or "").strip()
        sig.append(_sig("port", f"{port}/{proto} {svc}", "info",
                        f"Open port {port}/{proto} running {svc}" + (f" ({ver})" if ver else ""),
                        detail=ver, port=int(port), service=svc))
    return sig


def _robots(out: str) -> List[Signal]:
    sig: List[Signal] = []
    for m in re.finditer(r"Disallow:\s*(/\S*)", out):
        path = m.group(1)
        sens = _is_sensitive(path)
        sig.append(_sig("path", path, "low" if sens else "info",
                        f"robots.txt discloses hidden path {path}" + (" (looks sensitive)" if sens else ""),
                        path=path, source="robots.txt"))
    return sig


def _gobuster(out: str) -> List[Signal]:
    sig: List[Signal] = []
    for m in re.finditer(r"(/\S+)\s+\(Status:\s*(\d+)\)\s*\[Size:\s*(\d+)\]", out):
        path, status = m.group(1), int(m.group(2))
        sens = _is_sensitive(path)
        sev = "high" if (sens and status == 200) else ("medium" if sens else "info")
        sig.append(_sig("path", f"{path} [{status}]", sev,
                        f"Discovered endpoint {path} (HTTP {status})" + (" — sensitive, worth looting" if sens else ""),
                        path=path, status=status))
    return sig


_NIKTO_NOISE = ("items checked", "host(s) tested", "host maximum execution", "start time",
                "end time", "no cgi", "retrieved x-powered", "target ", "cookie ", "entries which should",
                "allowed http methods", "server banner has changed", "ip address", "reported on remote host",
                "0 error", "ssl info", "rfc-")
_NIKTO_MED = ("osvdb", "outdated", "directory indexing", "indexing found", "might be interesting",
              "sql", "traversal", "disclosure", "default file", "backup")


def _nikto(out: str) -> List[Signal]:
    sig: List[Signal] = []
    for raw in out.splitlines():
        ln = raw.strip()
        if not ln.startswith("+ "):
            continue
        body = ln[2:].strip()
        low = body.lower()
        if any(n in low for n in _NIKTO_NOISE):
            continue
        if low.startswith("server:"):
            sig.append(_sig("tech", body[:70], "info", f"nikto confirms {body}", detail=body))
        elif "header is not present" in low or "not set" in low or "not defined" in low:
            sig.append(_sig("vuln", body[:70], "low", f"Missing hardening: {body}", detail=body, scanner="nikto"))
        elif any(k in low for k in _NIKTO_MED):
            sig.append(_sig("vuln", body[:70], "medium", f"nikto flag: {body}", detail=body, scanner="nikto"))
        else:
            sig.append(_sig("vuln", body[:70], "low", f"nikto note: {body}", detail=body, scanner="nikto"))
    return sig


def _sqlmap(out: str) -> List[Signal]:
    sig: List[Signal] = []
    if re.search(r"is vulnerable|injectable|Parameter:\s|might be injectable", out, re.I):
        param = re.search(r"Parameter:\s*(\w+)", out)
        dbms = re.search(r"back-end DBMS:\s*(.+)", out)
        ptxt = f" (parameter '{param.group(1)}')" if param else ""
        dtxt = f"; back-end DBMS {dbms.group(1).strip()}" if dbms else ""
        sig.append(_sig("vuln", "SQL injection confirmed", "critical",
                        f"sqlmap CONFIRMED SQL injection{ptxt}{dtxt}", detail=out[-400:], scanner="sqlmap"))
    return sig


def _generic(command: str, out: str) -> List[Signal]:
    sig: List[Signal] = []
    if "<script>" in command and "<script>" in out:
        sig.append(_sig("vuln", "Reflected XSS", "high",
                        "Injected <script> payload was reflected unescaped — reflected XSS",
                        detail="search parameter reflects input into HTML", scanner="manual"))
    if re.search(r"SQL syntax|You have an error in your SQL", out, re.I):
        sig.append(_sig("vuln", "SQL error leak (SQLi)", "high",
                        "Server leaked a raw SQL error on a quote — error-based SQL injection",
                        detail="SQL syntax error disclosed", scanner="manual"))
    for m in re.finditer(r"(API_?KEY|DB_?PASS|PASSWORD|SECRET)\s*[=:]\s*['\"]?([^'\";\s]{4,})", out, re.I):
        key, val = m.group(1), m.group(2)
        sig.append(_sig("secret", f"{key} exposed", "critical",
                        f"Hard-coded credential leaked: {key} = {val[:4]}…{val[-2:] if len(val) > 6 else ''}",
                        detail=f"{key} found in response body", scanner="manual"))
    return sig


_TOOL_PARSERS = {
    "whatweb": _whatweb, "nmap": _nmap, "gobuster": _gobuster,
    "dirb": _gobuster, "ffuf": _gobuster, "nikto": _nikto, "sqlmap": _sqlmap,
}


def interpret(tool: str, command: str, output: str, returncode: Any = 0) -> List[Signal]:
    """Return the intel signals a single tool output reveals (de-duplicated)."""
    out = strip_ansi(output or "")
    tool = (tool or "").split("/")[-1].lower()
    sig: List[Signal] = []
    parser = _TOOL_PARSERS.get(tool)
    if parser:
        sig += parser(out)
    elif tool == "curl" and "robots.txt" in (command or ""):
        sig += _robots(out)
    sig += _generic(command or "", out)
    best: Dict[str, Signal] = {}
    for s in sig:
        k = f"{s['type']}:{s['label']}"
        if k not in best or SEV_RANK[s["severity"]] > SEV_RANK[best[k]["severity"]]:
            best[k] = s
    # Stage every signal in the kill chain and tag it with MITRE ATT&CK, so the
    # map can group by phase and filter by technique (shape wins over tool name).
    tag = phases.classify(tool, command or "")
    for s in best.values():
        s.setdefault("phase", tag["phase"])
        s.setdefault("tactic", tag["tactic"])
        s.setdefault("technique", tag["technique"])
        s.setdefault("technique_name", tag["technique_name"])
    return list(best.values())


def worst_severity(signals: List[Signal]) -> str:
    if not signals:
        return "info"
    return max(signals, key=lambda s: SEV_RANK.get(s["severity"], 0))["severity"]
