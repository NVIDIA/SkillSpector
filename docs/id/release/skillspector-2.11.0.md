# SkillSpector v2.11.0

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.11.0.md)

Released: 2026-08-28

## Ringkasan

SkillSpector 2.11.0 memperluas cakupan rantai pasokan ke versi dependensi npm yang terpasang, menambahkan analisis terbatas untuk hook lifecycle bawaan dan izin proyek, serta memperkenalkan kontrol sampling LLM opsional. Ini juga memperbaiki panduan penyedia dan perutean fallback, mendukung traversal file yang aman di lingkungan Linux terbatas, dan menghapus dua false positif MP3/P6 yang dilaporkan tanpa melemahkan deteksi direktif.

## Sorotan

- Menyelesaikan versi npm langsung dan transitif yang persis dari `package-lock.json` dan `npm-shrinkwrap.json` sebelum analisis kerentanan.
- Menambahkan temuan BH1–BH3 untuk hook lifecycle bawaan, transfer konten sensitif ke jaringan secara langsung yang terbukti, dan mode izin proyek yang luas atau diabaikan.
- Menambahkan kontrol `SKILLSPECTOR_TEMPERATURE` dan `SKILLSPECTOR_SEED` sambil mempertahankan default penyedia ketika tidak diatur.
- Menghindari temuan MP3 dan P6 untuk deskripsi cakupan nominal dan aturan cetak CSS yang dilaporkan sambil mempertahankan direktif reset dan pengungkapan yang dapat ditindaklanjuti.

## Ditambahkan

- Memparsing versi lockfile npm 1, 2, dan 3 di bawah batas sumber daya analisis dependensi yang ada, termasuk instalasi bersarang dan beberapa versi terpasang untuk paket yang sama.
- Menganalisis `hooks/hooks.json`, `.claude/settings.json`, dan `.claude/settings.local.json` untuk eksekusi hook bawaan (BH1), transfer konten peristiwa atau file ke jaringan secara langsung yang terbukti (BH2), dan permukaan izin yang luas (BH3).
- Menambahkan validasi `SKILLSPECTOR_TEMPERATURE` opsional untuk penyedia yang dihosting dan meneruskan `SKILLSPECTOR_SEED` opsional untuk endpoint OpenAI-compatible dan Azure OpenAI.

## Diubah

- Memperluas `skillspector scan --help` untuk menampilkan semua penyedia LLM yang didukung, baik yang dihosting, lokal, kompatibel, maupun berbasis CLI, beserta jalur autentikasinya.
- Menyelesaikan default model yang dikonfigurasi dari penyedia yang benar-benar membangun model chat ketika kredensial OpenAI memenuhi jalur fallback.

## Diperbaiki

- Menelusuri komponen jalur antara dengan `O_PATH` ketika tersedia agar sandbox Linux terbatas tidak memerlukan akses baca ke setiap induk; perlindungan file final dan tanpa symlink tetap tidak berubah.
- Menekan hanya tata bahasa nominal yang terbatas yang dilaporkan untuk `initial/reset state` dan `descendant/compound/print rules are NOT evaluated`, termasuk baris yang dilaporkan.
- Mempertahankan deteksi MP3 dan P6 untuk imperatif, instruksi yang membatasi agen, tindak lanjut anaforik, konten benign/jahat campuran, dan tata bahasa di sekitar yang tidak dikenali.

## Keamanan

- Memindai versi lockfile npm yang persis, termasuk salinan transitif dan non-hoisted, daripada hanya bergantung pada rentang manifes.
- Melaporkan jangkauan hook bawaan bersyarat, bukti transfer remote sensitif yang tertutup, dan permukaan izin proyek yang dinyatakan tanpa mengeksekusi konten bawaan.
- Mempertahankan pembukaan file relatif descriptor tanpa mengikuti, sambil mengizinkan traversal aman melalui izin induk pencarian-only pada sistem Linux yang didukung.
- Menjaga pengecualian frasa nominal yang baru tetap terbatas pada konteks dan fail-closed ketika framing direktif atau kelanjutan rujukan ada.

## Perubahan yang Membingkiri dan Migrasi

- Tidak ada perintah CLI, opsi, penyedia, atau lapangan laporan yang dihapus.
- Pemindaian yang ada mungkin melaporkan temuan BH1–BH3 baru untuk file hook dan setting bawaan yang didukung. Tinjau temuan tersebut dan gunakan mekanisme baseline yang ada hanya setelah memvalidasi permukaan eksekusi atau izin yang dinyatakan.
- `SKILLSPECTOR_TEMPERATURE` menerima nilai dari `0` sampai `1`, dan `SKILLSPECTOR_SEED` menerima bilangan bulat. Biarkan variabel keduanya tidak diatur atau kosong untuk mempertahankan default penyedia.

## Kedaluwarsa

- None.

## Validasi

- `uv lock --check` — lulus.
- `.venv/bin/pytest -q tests/unit/test_create_github_release.py tests/unit/test_github_release_workflow.py tests/unit/test_wheel_contents.py` — 11 lulus.
- Regresi target untuk permukaan eksekusi bawaan, lockfile npm, perutean dan sampling penyedia, traversal input yang aman, bantuan CLI, pelaporan, dan penanganan kontekstual MP3/P6 — 1.070 lulus dan 10 dilewati.
- `.venv/bin/ruff check src/ tests/ scripts/` — lulus.
- `.venv/bin/ruff format --check src/ tests/ scripts/` — 199 file sudah terformat.
- Membangun `skillspector-2.11.0-py3-none-any.whl` dan `skillspector-2.11.0.tar.gz`; `twine check` lulus untuk kedua distribusi.
- `skillspector --version` — melaporkan `SkillSpector v2.11.0`.
- Dry run helper rilis GitHub menyelesaikan tag `v2.11.0` dan catatan rilis versi yang cocok.
- `git diff --check` — lulus.

## Keterbatasan yang Diketahui

- Resolusi lockfile npm mencakup `package-lock.json` dan `npm-shrinkwrap.json`; lockfile Yarn dan pnpm tidak termasuk dalam rilis ini.
- Analisis permukaan eksekusi bawaan dibatasi pada jalur konfigurasi yang persis didukung dan tidak mengeksekusi hook. Temuan membedakan deklarasi yang memerlukan aktivasi bersyarat dari mode izin yang diabaikan oleh permukaan yang didukung.
- Dukungan Seed bergantung pada penyedia dan model dan hanya diteruskan ke endpoint OpenAI-compatible dan Azure OpenAI.
- Pengecualian nominal MP3/P6 sengaja mengenali hanya tata bahasa nominal terbatas yang dilaporkan; prosa ambigu lain tetap fail-closed untuk tinjauan manual.

## Referensi

- [GitHub PR #325](https://github.com/NVIDIA/SkillSpector/pull/325)
- [GitHub PR #344](https://github.com/NVIDIA/SkillSpector/pull/344)
- [GitHub PR #427](https://github.com/NVIDIA/SkillSpector/pull/427)
- [GitHub PR #429](https://github.com/NVIDIA/SkillSpector/pull/429)
- [GitHub PR #432](https://github.com/NVIDIA/SkillSpector/pull/432)
- [GitHub PR #443](https://github.com/NVIDIA/SkillSpector/pull/443)
- [GitHub PR #453](https://github.com/NVIDIA/SkillSpector/pull/453)