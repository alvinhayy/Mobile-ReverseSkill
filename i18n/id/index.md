---
title: Beranda
---

# Mobile-ReverseSkill

Toolkit **Agent Skills** yang dapat dipakai ulang untuk reverse engineering mobile, analisis
dinamis & fuzzing native secara **resmi/berotorisasi** — **Android, iOS & web**. Pipeline statis,
bypass runtime Frida, AFL++ on-device, dan slash command yang langsung jalan setelah `git clone`.

!!! danger "Aturan utama"
    **Hanya target yang berotorisasi** — aplikasi milik sendiri, kontrak, CTF, atau OSS. Trafik
    dinamis mengarah ke **backend sendiri atau lokal**, bukan produksi pihak ketiga. Fuzzing jalan
    offline terhadap pustaka lokal. Jaga identitas target, domain asli, dan secret agar tidak ikut
    ke **setiap** commit.

## Isi toolkit

<div class="cards">
<a class="card" href="commands.html#static"><div class="em">🧩</div><h4>reverse-engineer</h4><p>Analisis statis APK / IPA / bundle web — endpoint, secret, permission, alur kode, serta memisahkan endpoint asli dari honeypot yang ditanam.</p><div class="go">/re-static →</div></a>
<a class="card" href="commands.html#static"><div class="em">🎯</div><h4>mobile-vuln-hunt</h4><p>Signature ripgrep + taint semgrep opsional atas pohon hasil dekompilasi — 58 kelas kerentanan dengan akar masalah, signature, PoC, dan perbaikan.</p><div class="go">/vuln-hunt →</div></a>
<a class="card" href="commands.html#fuzzing"><div class="em">🐝</div><h4>afl-fuzzing</h4><p>AFL++ on-device untuk pustaka native .so Android — dengan kontrol poison-pointer yang membuktikan harness benar-benar mencapai target.</p><div class="go">/fuzz-run →</div></a>
</div>

## Mulai cepat

Clone repo — setiap provider agent sudah terpasang dari sumber canonical yang di-commit, jadi tidak
ada yang perlu dikonfigurasi setelah clone.

```bash
# 1. clone — tanpa setup setelah ini
git clone https://github.com/alvinhayy/Mobile-ReverseSkill
cd Mobile-ReverseSkill

# 2. deteksi stack, lalu jalankan pipeline statisnya
./scripts/detect-stack.sh app.apk          # flutter | react-native | unity | native …
./scripts/analyze-android.sh app.apk out/app
```

!!! tip "Sudah di dalam agent?"
    Cukup ketik `/re-static app.apk` — skill akan menjalankan seluruh tahap statis dan menulis
    `FINDINGS.md`. Lihat [referensi perintah](commands.md) lengkap.

## Metode

Setiap engagement mengikuti tulang punggung lima fase yang sama, dipetakan ke checklist OWASP MASTG
di [Alur kerja & MASTG](WORKFLOW.md).

| Fase | Yang terjadi | Titik masuk |
|---|---|---|
| **Deteksi** | Fingerprint framework | `detect-stack.sh` |
| **Statis** | Endpoint, secret, alur, permukaan serangan | [`/re-static`](commands.md#static) |
| **Lab** | AVD ter-root + CA proxy + `frida-server` | [`/spawn` · `/setup`](commands.md#lab--device) |
| **Dinamis** | Unpin TLS, bypass RASP, amati trafik | [`/observe-runtime`](commands.md#dynamic) |
| **Fuzz** | AFL++ pada parser input tak tepercaya | [`/fuzz-run`](commands.md#fuzzing) |

## Jalan di semua agent

Skill, slash command & panduan agent dikirim dalam **format native** tiap alat — digenerasi dari
sumber canonical dan di-commit, sehingga clone biasa langsung jalan di mana saja:

✓ Claude Code &nbsp; · &nbsp; ✓ opencode &nbsp; · &nbsp; ✓ Codex &nbsp; · &nbsp;
✓ Gemini CLI &nbsp; · &nbsp; ✓ Cursor &nbsp; · &nbsp; ✓ Copilot &nbsp; · &nbsp;
✓ Windsurf &nbsp; · &nbsp; ✓ Amp &nbsp; · &nbsp; ✓ Crush &nbsp; · &nbsp; ✓ ZCode

!!! info "Backend intercept — Burp atau Gori"
    Dua backend intercept HTTP(S) yang bisa dipertukarkan sudah terpasang di `.mcp.json`:
    **Burp** (`mcp__burp__*`, proxy `:8080`) dan **Gori** (`mcp__gori__*`, proxy `:8070`).
    Pilih salah satu per sesi — detail di [Lab & setup MCP](MCP-SETUP.md).
