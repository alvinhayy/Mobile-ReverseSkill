---
title: Home
---

# Mobile-ReverseSkill

A reusable toolkit of **Agent Skills** for authorized mobile reverse engineering, dynamic
analysis & native fuzzing — **Android, iOS & web**. Static pipelines, Frida runtime bypasses,
on-device AFL++, and slash commands that work straight after `git clone`.

!!! danger "Golden rule"
    **Authorized targets only** — apps you own, are contracted for, CTF, or OSS. Dynamic traffic
    hits your **own or local backend**, never third-party production. Fuzzing runs offline against
    local libraries. Keep target identity, real domains and secrets out of **every** commit.

## What's inside

<div class="cards">
<a class="card" href="commands.html#static"><div class="em">🧩</div><h4>reverse-engineer</h4><p>Static analysis of APK / IPA / web bundles — endpoints, secrets, permissions, code flow, and separating real endpoints from planted honeypots.</p><div class="go">/re-static →</div></a>
<a class="card" href="commands.html#static"><div class="em">🎯</div><h4>mobile-vuln-hunt</h4><p>Ripgrep signatures + optional semgrep taint over decompiled trees — 58 vuln classes with root cause, signature, PoC and fix.</p><div class="go">/vuln-hunt →</div></a>
<a class="card" href="commands.html#fuzzing"><div class="em">🐝</div><h4>afl-fuzzing</h4><p>On-device AFL++ for Android native .so libraries — with a poison-pointer control that validates the harness actually reaches the target.</p><div class="go">/fuzz-run →</div></a>
</div>

## Quick start

Clone the repo — every agent provider is wired from committed canonical sources, so there is
nothing to configure after the clone.

```bash
# 1. clone — zero setup after this
git clone https://github.com/alvinhayy/Mobile-ReverseSkill
cd Mobile-ReverseSkill

# 2. detect the stack, then run its static pipeline
./scripts/detect-stack.sh app.apk          # flutter | react-native | unity | native …
./scripts/analyze-android.sh app.apk out/app
```

!!! tip "Already inside an agent?"
    Just type `/re-static app.apk` — the skill drives the whole static pass and writes a
    `FINDINGS.md`. See the full [command reference](commands.md).

## The method

Every engagement follows the same five-phase spine, mapped to the OWASP MASTG checklist in
[Workflow & MASTG](WORKFLOW.md).

| Phase | What happens | Entry point |
|---|---|---|
| **Detect** | Fingerprint the framework | `detect-stack.sh` |
| **Static** | Endpoints, secrets, flow, attack surface | [`/re-static`](commands.md#static) |
| **Lab** | Rooted AVD + proxy CA + `frida-server` | [`/spawn` · `/setup`](commands.md#lab--device) |
| **Dynamic** | TLS unpin, RASP bypass, observe traffic | [`/observe-runtime`](commands.md#dynamic) |
| **Fuzz** | AFL++ on parsers of untrusted input | [`/fuzz-run`](commands.md#fuzzing) |

## Runs in every agent

Skills, slash commands and the agent guide ship in each tool's **native format** — generated from
the canonical sources and committed, so a plain clone works everywhere:

✓ Claude Code &nbsp; · &nbsp; ✓ opencode &nbsp; · &nbsp; ✓ Codex &nbsp; · &nbsp;
✓ Gemini CLI &nbsp; · &nbsp; ✓ Cursor &nbsp; · &nbsp; ✓ Copilot &nbsp; · &nbsp;
✓ Windsurf &nbsp; · &nbsp; ✓ Amp &nbsp; · &nbsp; ✓ Crush &nbsp; · &nbsp; ✓ ZCode

!!! info "Intercept backends — Burp or Gori"
    Two interchangeable HTTP(S)-intercept MCP backends are wired in `.mcp.json`:
    **Burp** (`mcp__burp__*`, proxy `:8080`) and **Gori** (`mcp__gori__*`, proxy `:8070`).
    Pick one per session — details in [Lab & MCP setup](MCP-SETUP.md).
