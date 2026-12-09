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


def test_steer_queue_roundtrip(base_url):
    gb = GlassBoxClient(base_url)
    gb.session("http://t.example", source="test")
    gb.steer("focus", "/admin")
    instr = gb.poll_steer()
    assert len(instr) == 1 and instr[0]["action"] == "focus" and instr[0]["target"] == "/admin"
    assert gb.poll_steer() == []          # consumed/cleared


def test_mcp_shim_run_command_executes_and_observes(base_url):
    import json
    import urllib.request

    def rpc(obj):
        req = urllib.request.Request(base_url + "/mcp", data=json.dumps(obj).encode(),
                                     method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            return json.load(r)

    assert rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})["result"]["serverInfo"]["name"] == "GlassBox"
    assert rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"][0]["name"] == "run_command"

    call = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "run_command",
        "arguments": {"command": "echo \"API_KEY='sk-test-abcdef'\"", "target": "http://mcp.example"}}})
    assert call["result"]["isError"] is False

    # the shim created an mcp session whose step carries the interpreted secret signal
    with urllib.request.urlopen(f"{base_url}/api/sessions") as r:
        sessions = json.load(r)["sessions"]
    mcp_sessions = [s for s in sessions if s["source"] == "mcp"]
    assert mcp_sessions and mcp_sessions[0]["step_count"] >= 1


def test_think_and_agent_attribution(base_url):
    import json, urllib.request
    gb = GlassBoxClient(base_url)
    sid = gb.session("http://t.example", source="orchestrator")
    gb.think("mapping the surface", agent="recon-agent")
    gb.observe("nmap", "nmap -sV t", "8000/tcp open http", 0, agent="recon-agent")
    gb.observe("curl", "curl t/x", "ok", 0)  # no agent -> defaults to session source

    with urllib.request.urlopen(f"{base_url}/api/sessions/{sid}") as r:
        s = json.load(r)
    assert any(t["agent"] == "recon-agent" and "mapping" in t["text"] for t in s["thoughts"])
    agents = {st["agent"] for st in s["steps"]}
    assert "recon-agent" in agents and "orchestrator" in agents  # default fell back to source


def test_mcp_think_tool(base_url):
    import json, urllib.request

    def rpc(obj):
        req = urllib.request.Request(base_url + "/mcp", data=json.dumps(obj).encode(),
                                     method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            return json.load(r)

    names = [t["name"] for t in rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]]
    assert "think" in names and "run_command" in names
    out = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "think", "arguments": {"text": "trying error-based SQLi", "agent": "exploit"}}})
    assert out["result"]["isError"] is False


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
