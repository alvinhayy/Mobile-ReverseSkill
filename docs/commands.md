---
title: Commands
---

# Slash commands

Fifteen canonical slash commands live in [`commands/`](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/commands)
and are synced into every provider's native format by
[`scripts/sync-providers.sh`](https://github.com/alvinhayy/Mobile-ReverseSkill/blob/main/scripts/sync-providers.sh).
Type them in any supported agent, or read the canonical `.md` as a plain runbook.

!!! note "Codex"
    Codex has no user-defined slash menu — it gets the **skills** instead (model-invoked). Typing
    `/re-static …` as text still works.

## Static analysis { #static }

| Command | What it does |
|---|---|
| `/re-static <apk\|ipa\|web>` | Static-analyze a bundle — endpoints, secrets, permissions, code flow and deception (honeypot) separation. |
| `/vuln-hunt` | Hunt vuln classes (IPC, WebView, providers, TLS, storage, crypto) over a decompiled tree — ripgrep signatures + optional semgrep taint, triage, per-class PoC. |
| `/pull-apps <package\|bundle-id>` | Acquire an Android app (base APK + splits) or an iOS IPA from an **authorized** connected device. |
| `/merge-apks <dir\|xapk\|apks\|apkm>` | Merge a split app into one installable, signed APK (APKEditor) — do this before patching. |
| `/patch-apk <apk>` | Statically patch, rebuild, re-sign (Frida-independent), or `depin` via apk-mitm. |

## Lab & device { #lab--device }

| Command | What it does |
|---|---|
| `/spawn [avd-name]` | Boot a rooted KernelSU AVD — auto-picks the only one, else name it. |
| `/root-avd [api]` | Set up a rooted, anti-detection AVD (KernelSU on Apple Silicon, Magisk on x86_64). |
| `/setup [burp\|gori\|httptoolkit\|all]` | Prep the device for dynamic analysis — intercepting-proxy CA (**Burp** or **Gori**) in the trust store + `frida-server` + `uiautomator2-mcp`. |

## Dynamic { #dynamic }

| Command | What it does |
|---|---|
| `/frida-run <package> [script.js …]` | Spawn the app with `runtime/` bypass scripts attached (TLS / emulator / RASP / attestation). |
| `/observe-runtime <package> [re-out]` | Autonomous runtime observation — reads static protections + flow, attaches the right bypasses, drives the app via `uiautomator2-mcp`, correlates behaviour. |
| `/scope-flow <package>` | Scope-constrained runtime analysis of **one** feature flow, driven by its Figma design. |

## Fuzzing { #fuzzing }

| Command | What it does |
|---|---|
| `/fuzz-build` | Build AFL++ for Android arm64 + the fuzzing harness, and push to the emulator. |
| `/fuzz-validate` | Prove the harness actually reaches the target (poison-pointer + under-alloc controls). |
| `/fuzz-run [seconds]` | Run an on-device AFL++ campaign in a live tab (AFL TUI) and triage crashes. |
| `/fuzz-source <url\|path> <entry-fn>` | Coverage-guided fuzz an **open-source** C/C++ library on the host (AFL++ / libFuzzer). |

---

!!! tip "Interactive & long-running steps open in a new tab"
    Steps that need a live CLI (Frida REPL, emulator boot, `frida-server`, a fuzz campaign) launch
    via `scripts/run-in-tab.sh <label> "<command>"` in a new terminal tab, mirrored to
    `~/.mre-runs/<label>-*.log` for the agent to tail.
