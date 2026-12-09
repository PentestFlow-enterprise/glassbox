"""End-to-end: start the real server in a thread and drive it with GlassBoxClient."""
import threading
import time

import pytest

from glassbox import GlassBoxClient
from glassbox.server import serve


@pytest.fixture()
def base_url():
    httpd = serve("127.0.0.1", 0)              # port 0 = ephemeral
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    time.sleep(0.1)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()


def test_session_and_observe_roundtrip(base_url):
    gb = GlassBoxClient(base_url)
    sid = gb.session("http://127.0.0.1:8000", source="test-agent")
    assert sid

    # one-shot observe with a finding-bearing output
    res = gb.observe("nmap", "nmap -sV -p 8000 127.0.0.1",
                     "8000/tcp open  http    Apache httpd 2.2.8", 0)
    sigs = res["step"]["signals"]
    assert any(s["type"] == "port" for s in sigs)

    # the session now reflects the step + interpreted signal
    import urllib.request, json
    with urllib.request.urlopen(f"{base_url}/api/sessions/{sid}") as r:
        sess = json.load(r)
    assert sess["host"] == "127.0.0.1"
    assert len(sess["steps"]) == 1
    assert sess["steps"][0]["tool"] == "nmap"


def test_step_context_manager_marks_running_then_interprets(base_url):
    gb = GlassBoxClient(base_url)
    gb.session("http://t.example", source="test")
    with gb.step("curl", "curl -s http://t.example/config.php.bak") as s:
        s.output = "$API_KEY='sk-live-demo-0xDEADBEEF';"
        s.returncode = 0
    sess = GlassBoxClient(base_url)  # fresh client, same server
    import urllib.request, json
    with urllib.request.urlopen(f"{base_url}/api/sessions/{gb.session_id}") as r:
        data = json.load(r)
    step = data["steps"][-1]
    assert step["status"] == "success"
    assert any(x["type"] == "secret" for x in step["signals"])
