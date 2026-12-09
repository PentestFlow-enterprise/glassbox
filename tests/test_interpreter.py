"""Tests for the GlassBox interpreter — real tool-output snippets (ANSI included)."""
from glassbox import interpreter as si


def test_target_host():
    assert si.target_host("http://127.0.0.1:8000/x") == "127.0.0.1"
    assert si.target_host("example.com:443") == "example.com"


def test_nmap_open_ports():
    out = ("PORT     STATE SERVICE VERSION\n"
           "8000/tcp open  http    Apache httpd 2.2.8 ((Ubuntu) PHP/5.2.4-2ubuntu5)\n")
    ports = [s for s in si.interpret("nmap", "nmap -sV 127.0.0.1", out, 0) if s["type"] == "port"]
    assert len(ports) == 1 and ports[0]["port"] == 8000


def test_gobuster_flags_sensitive_paths_high():
    out = "/login (Status: 200) [Size: 190]\n/config.php.bak (Status: 200) [Size: 106]\n"
    paths = {s["label"].split()[0]: s for s in si.interpret("gobuster", "gobuster dir", out, 0) if s["type"] == "path"}
    assert paths["/config.php.bak"]["severity"] == "high"
    assert paths["/login"]["severity"] == "info"


def test_whatweb_flags_eol_stack():
    out = "http://t [200 OK] HTTPServer[Apache/2.2.8 (Ubuntu) PHP/5.2.4-2ubuntu5], PHP[5.2.4], Title[MegaCorp]"
    tech = [s for s in si.interpret("whatweb", "whatweb http://t", out, 0) if s["type"] == "tech"][0]
    assert tech["severity"] == "medium"


def test_reflected_xss():
    sigs = si.interpret("curl", 'curl "http://t/search?q=<script>alert(1)</script>"',
                        "<h2>Results for: <script>alert(1)</script></h2>", 0)
    assert any("XSS" in s["label"] for s in sigs) and si.worst_severity(sigs) == "high"


def test_sql_error_leak():
    out = "SQL syntax error near: SELECT * FROM users\nYou have an error in your SQL syntax; check the manual for MySQL"
    assert any("SQL" in s["label"] for s in si.interpret("curl", "curl -X POST http://t/login", out, 0))


def test_exposed_secret():
    out = "$DB_PASS='P@ssw0rd!';\n$API_KEY='sk-live-demo-0xDEADBEEF';"
    sigs = si.interpret("curl", "curl http://t/config.php.bak", out, 0)
    assert len([s for s in sigs if s["type"] == "secret"]) >= 2 and si.worst_severity(sigs) == "critical"


def test_nikto_filters_noise():
    out = ("+ Server: Apache/2.2.8\n+ The anti-clickjacking X-Frame-Options header is not present.\n"
           "+ 6544 items checked: 0 error(s) and 10 item(s) reported on remote host\n+ No CGI Directories found\n")
    vulns = [s for s in si.interpret("nikto", "nikto -host http://t", out, 0) if s["type"] == "vuln"]
    assert len(vulns) == 1 and vulns[0]["severity"] == "low"  # only the missing header; stats dropped


def test_unknown_tool_safe():
    assert si.interpret("echo", "echo hi", "hi", 0) == []
