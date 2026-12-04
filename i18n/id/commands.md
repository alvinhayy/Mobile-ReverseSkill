---
title: Perintah
---

# Slash command

Lima belas slash command canonical ada di
[`commands/`](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/commands) dan disinkronkan
ke format native tiap provider oleh
[`scripts/sync-providers.sh`](https://github.com/alvinhayy/Mobile-ReverseSkill/blob/main/scripts/sync-providers.sh).
Ketik di agent mana pun yang didukung, atau baca `.md` canonical sebagai runbook biasa.

!!! note "Codex"
    Codex tidak punya menu slash buatan pengguna — ia memakai **skill** sebagai gantinya
    (model-invoked). Mengetik `/re-static …` sebagai teks tetap bisa.

## Analisis statis { #static }

| Perintah | Fungsi |
|---|---|
| `/re-static <apk\|ipa\|web>` | Analisis statis sebuah bundle — endpoint, secret, permission, alur kode, dan pemisahan deception (honeypot). |
| `/vuln-hunt` | Berburu kelas kerentanan (IPC, WebView, provider, TLS, storage, crypto) atas pohon dekompilasi — signature ripgrep + taint semgrep opsional, triase, PoC per kelas. |
| `/pull-apps <package\|bundle-id>` | Ambil aplikasi Android (base APK + split) atau IPA iOS dari perangkat **berotorisasi** yang tersambung. |
| `/merge-apks <dir\|xapk\|apks\|apkm>` | Gabungkan aplikasi split menjadi satu APK terpasang & tertandatangani (APKEditor) — lakukan sebelum patching. |
| `/patch-apk <apk>` | Patch statis, rebuild, tandatangani ulang (independen Frida), atau `depin` via apk-mitm. |

## Lab & perangkat { #lab--device }

| Perintah | Fungsi |
|---|---|
| `/spawn [avd-name]` | Boot AVD KernelSU ter-root — otomatis memilih satu-satunya, jika tidak sebutkan namanya. |
| `/root-avd [api]` | Siapkan AVD ter-root anti-deteksi (KernelSU di Apple Silicon, Magisk di x86_64). |
| `/setup [burp\|gori\|httptoolkit\|all]` | Siapkan perangkat untuk analisis dinamis — CA proxy intercept (**Burp** atau **Gori**) di trust store + `frida-server` + `uiautomator2-mcp`. |

## Dinamis { #dynamic }

| Perintah | Fungsi |
|---|---|
| `/frida-run <package> [script.js …]` | Spawn aplikasi dengan script bypass `runtime/` terpasang (TLS / emulator / RASP / attestation). |
| `/observe-runtime <package> [re-out]` | Observasi runtime otonom — membaca proteksi + alur statis, memasang bypass yang tepat, menggerakkan aplikasi via `uiautomator2-mcp`, mengkorelasikan perilaku. |
| `/scope-flow <package>` | Analisis runtime terbatas pada **satu** alur fitur, dipandu desain Figma-nya. |

## Fuzzing { #fuzzing }

| Perintah | Fungsi |
|---|---|
| `/fuzz-build` | Build AFL++ untuk Android arm64 + harness fuzzing, lalu push ke emulator. |
| `/fuzz-validate` | Buktikan harness benar-benar mencapai target (kontrol poison-pointer + under-alloc). |
| `/fuzz-run [seconds]` | Jalankan kampanye AFL++ on-device di tab live (AFL TUI) dan triase crash. |
| `/fuzz-source <url\|path> <entry-fn>` | Fuzz coverage-guided pustaka C/C++ **open-source** di host (AFL++ / libFuzzer). |

---

!!! tip "Langkah interaktif & berdurasi panjang dibuka di tab baru"
    Langkah yang butuh CLI live (Frida REPL, boot emulator, `frida-server`, kampanye fuzz) dibuka
    via `scripts/run-in-tab.sh <label> "<command>"` di tab terminal baru, dicerminkan ke
    `~/.mre-runs/<label>-*.log` untuk di-tail agent.
