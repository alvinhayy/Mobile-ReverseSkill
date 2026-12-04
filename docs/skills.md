---
title: Skills
---

# Agent Skills

Three composable, model-invoked skills live in
[`skills/`](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills). An agent loads a
skill when the task matches its description; each one orchestrates the repo's scripts, Frida
helpers and reference docs.

<div class="grid cards" markdown>

-   :material-magnify-scan:{ .lg .middle } &nbsp; **reverse-engineer**

    ---

    Static analysis of Android APKs, iOS IPAs and web bundles — extract endpoints, secrets,
    permissions and code flow, separate real endpoints from planted honeypots, and report as
    JSON + Markdown.

    [:octicons-arrow-right-24: Source](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills/reverse-engineer)

-   :material-target:{ .lg .middle } &nbsp; **mobile-vuln-hunt**

    ---

    Vulnerability-class detection over decompiled trees — ripgrep signatures (zero deps) +
    optional semgrep taint rules, then triage (exported check, attacker-APK discipline) and
    per-class dynamic PoCs.

    [:octicons-arrow-right-24: Source](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills/mobile-vuln-hunt)

-   :material-bee:{ .lg .middle } &nbsp; **afl-fuzzing**

    ---

    Greybox-fuzz Android native `.so` libraries **on-device** with AFL++ — cross-compile for
    arm64, harness a JNI parser with a stub `JNIEnv`, detect bugs with ASan/`libdislocator`, and
    validate the harness actually reaches the target.

    [:octicons-arrow-right-24: Source](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills/afl-fuzzing)

</div>

## How skills, commands and scripts fit together

The canonical files define behaviour once; provider copies only adapt it to each agent's native
format. At runtime the agent combines **skills** (methodology) and **commands** (entry points)
with local **scripts**, **Frida helpers** (`runtime/`) and optional **MCP** interfaces, then feeds
evidence back into the next analysis pass.

```text
detect stack → static (endpoints/secrets/flow) → lab (/spawn,/setup)
            → dynamic/observe (Frida) → fuzz parsers of untrusted input
```

See the [Workflow & MASTG](WORKFLOW.md) checklist for the end-to-end method.
