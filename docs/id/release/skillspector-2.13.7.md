# SkillSpector 2.13.7

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.7.md)


Rilis ini berasal dari `main` pada `2d0c6ddcb`. Rilis sebelumnya memakai cabang pemeliharaan 2.13. Perubahan di bawah mencakup pekerjaan sebelumnya di `main` dan perbaikan yang digabung setelah 2.13.6 terbit. [Rilis 2.13.6 yang terbit](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.6)

## Pemindai dan laporan

- Memperbaiki batas perintah dan sumber di shell, Python, JavaScript, TypeScript, PowerShell, Markdown, dan teks terstruktur. Pindaian mempertahankan lokasi sumber untuk operand perintah yang tak terurai dan inspeksi lain yang tidak lengkap. [#1151](https://github.com/NVIDIA/SkillSpector/pull/1151), [#1152](https://github.com/NVIDIA/SkillSpector/pull/1152), [#1153](https://github.com/NVIDIA/SkillSpector/pull/1153), [#1154](https://github.com/NVIDIA/SkillSpector/pull/1154), [#1127](https://github.com/NVIDIA/SkillSpector/pull/1127)
- Menjaga template Git host agar tidak masuk ke pindaian URL Git. Laporan mencakup asal akuisisi yang telah disanitasi dan menyebutkan pengecualian akar rekursif bawaan seperti `.git/` dan `.venv/` tanpa menghitung direktori tersebut terhadap cakupan. [#1161](https://github.com/NVIDIA/SkillSpector/pull/1161), [#1118](https://github.com/NVIDIA/SkillSpector/pull/1118), [#1180](https://github.com/NVIDIA/SkillSpector/pull/1180)
- Menunjuk temuan RP3 ke bidang versi manifes dan menyertakan potongan versi yang terbatas. Menandai temuan tool-poisoning MCP dengan MITRE ATLAS `AML.T0110`. [#1183](https://github.com/NVIDIA/SkillSpector/pull/1183), [#1134](https://github.com/NVIDIA/SkillSpector/pull/1134)
- Membaca deklarasi dependensi dari tabel Poetry, PDM, Hatch, dan uv di `pyproject.toml`. Mendukung `--yara-rules-dir` saat menghasilkan basis sehingga pindai dan basis dapat menggunakan aturan tambahan yang sama. [#190](https://github.com/NVIDIA/SkillSpector/pull/190), [#1117](https://github.com/NVIDIA/SkillSpector/pull/1117)
- Mempertahankan penanganan metadata versi YAML yang diutamakan tanda kutip, termasuk frontmatter bersarang. Rujukan file nyata dan teks mirip versi yang diutamakan tanda kutip di tempat lain dalam dokumen tetap mempertahankan pemeriksaan rujukan. [#525](https://github.com/NVIDIA/SkillSpector/pull/525)

## MCP dan penyedia

- Menggunakan API Registry MCP resmi yang stabil dan menerima UTF-8 BOM pada JSON Registry lokal. Pemanggil MCP dapat meminta `include_report=false` untuk menghilangkan laporan yang dirender dari respons alat. [#1130](https://github.com/NVIDIA/SkillSpector/pull/1130), [#1136](https://github.com/NVIDIA/SkillSpector/pull/1136), [#1103](https://github.com/NVIDIA/SkillSpector/pull/1103)
- Menambahkan dukungan penyedia regional MiniMax dan memperbarui default NV Build menjadi GLM-5.3 Flash. [#366](https://github.com/NVIDIA/SkillSpector/pull/366), [#1009](https://github.com/NVIDIA/SkillSpector/pull/1009)
- Memperbarui versi terkunci pyasn1, cryptography, PyJWT, LangGraph, dan LangGraph Checkpoint untuk advisories dependensi. [#1148](https://github.com/NVIDIA/SkillSpector/pull/1148), [#1095](https://github.com/NVIDIA/SkillSpector/pull/1095)

## Dokumentasi dan pengemasan rilis

- Memperjelas stdout Windows, penemuan skill rekursif, temuan API Python, dan pemeriksaan eksekusi serta kelengkapan untuk gerbang instalasi. [#1017](https://github.com/NVIDIA/SkillSpector/pull/1017), [#1172](https://github.com/NVIDIA/SkillSpector/pull/1172), [#1169](https://github.com/NVIDIA/SkillSpector/pull/1169), [#1182](https://github.com/NVIDIA/SkillSpector/pull/1182), [#1184](https://github.com/NVIDIA/SkillSpector/pull/1184)
- Memindahkan contoh sampel analyzer statis ke fixture teks dan membatasi tes AST bersama pada fixture yang dipindai, termasuk sumber CRLF. [#1143](https://github.com/NVIDIA/SkillSpector/pull/1143), [#1181](https://github.com/NVIDIA/SkillSpector/pull/1181)
- Menjaga distribusi sumber terbatas pada sumber runtime, metadata build, README, dan file lisensi. Alur rilis yang disetujui membangun dan memverifikasi kedua artefak GitHub. Unggahan PyPI dan TestPyPI menggunakan Trusted Publishing setelah lingkungan dan pemilih indeks yang sesuai dikonfigurasi. [#1179](https://github.com/NVIDIA/SkillSpector/pull/1179)

Tinjau basis yang terikat versi saat meng-upgrade. Konsumen harus terus menangani `complete_with_caveats` dan memeriksa diagnostik cakupan sesuai kebijakan instalasi mereka.
