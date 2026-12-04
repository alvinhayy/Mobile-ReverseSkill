---
title: Skill
---

# Agent Skills

Tiga skill yang dapat dikomposisi dan dipanggil model ada di
[`skills/`](https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills). Agent memuat sebuah
skill saat tugas cocok dengan deskripsinya; masing-masing mengorkestrasi script repo, helper Frida,
dan dokumen referensi.

<div class="cards">
<a class="card" href="https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills/reverse-engineer"><div class="em">🧩</div><h4>reverse-engineer</h4><p>Analisis statis APK Android, IPA iOS, dan bundle web — ekstraksi endpoint, secret, permission, dan alur kode, memisahkan endpoint asli dari honeypot, lapor sebagai JSON + Markdown.</p><div class="go">Sumber →</div></a>
<a class="card" href="https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills/mobile-vuln-hunt"><div class="em">🎯</div><h4>mobile-vuln-hunt</h4><p>Deteksi kelas kerentanan atas pohon dekompilasi — signature ripgrep (tanpa dependensi) + aturan taint semgrep opsional, lalu triase (cek exported, disiplin attacker-APK) dan PoC dinamis per kelas.</p><div class="go">Sumber →</div></a>
<a class="card" href="https://github.com/alvinhayy/Mobile-ReverseSkill/tree/main/skills/afl-fuzzing"><div class="em">🐝</div><h4>afl-fuzzing</h4><p>Greybox-fuzz pustaka native .so Android on-device dengan AFL++ — cross-compile untuk arm64, harness parser JNI dengan stub JNIEnv, deteksi bug dengan ASan/libdislocator, validasi jangkauan harness.</p><div class="go">Sumber →</div></a>
</div>

## Bagaimana skill, command, dan script menyatu

File canonical mendefinisikan perilaku sekali; salinan provider hanya menyesuaikannya ke format
native tiap agent. Saat runtime, agent memadukan **skill** (metodologi) dan **command** (titik
masuk) dengan **script** lokal, **helper Frida** (`runtime/`), dan antarmuka **MCP** opsional, lalu
mengumpankan bukti ke pass analisis berikutnya.

```text
deteksi stack → statis (endpoint/secret/alur) → lab (/spawn,/setup)
             → dinamis/observe (Frida) → fuzz parser input tak tepercaya
```

Lihat checklist [Alur kerja & MASTG](WORKFLOW.md) untuk metode menyeluruh.
