# SkillSpector v2.9.5

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.9.5.md)

Released: 2026-08-14

## Ringkasan

SkillSpector 2.9.5 memperluas dukungan penyedia, menambahkan baseline yang dikirim penulis secara opsional, dan memperkuat deteksi statis untuk deserialisasi tidak aman. Meningkatkan juga akurasi dan kompatibilitas analyzer di seluruh jalur pemindaian pola keamanan, dependensi MCP, dan YARA.

## Sorotan

- Menambahkan penyedia Ollama, Azure OpenAI, dan OpenAI-compatible generik.
- Menambahkan cakupan deteksi statis untuk pola deserialisasi tidak aman.
- Meningkatkan akurasi pemindaian dengan baseline yang dikirim secara opsional, false positif lebih rendah, dan lokasi sumber YARA yang lebih presisi.

## Ditambahkan

- Menambahkan dukungan Ollama untuk inferensi OpenAI-compatible lokal, perutean deployment Azure OpenAI, dan penyedia yang dapat dikonfigurasi untuk endpoint OpenAI-compatible lainnya.
- Menambahkan penemuan opsi dari `.skillspector-baseline.yaml` tingkat atas sementara menjaga baseline yang disediakan secara eksplisit sebagai otoritatif.
- Menambahkan cakupan analyzer untuk pola deserialisasi tidak aman yang direpresentasikan temuan AST10, TT6, dan DS1–DS4.

## Diubah

- Menggunakan offset byte saat memetakan kecocokan YARA kembali ke baris sumber sehingga konten non-ASCIS dilaporkan dengan akurat.
- Membingkiri penyaringan pasca otoritas destruktif YARA ke namespace aturan bawaan SkillSpector dan mempertahankan precedensi aturan bawaan yang deterministik.

## Diperbaiki

- Mengurangi false positif ketika bahasa sensitif keamanan secara eksplisit menolak perilaku yang tidak aman.
- Membatasi ketergantungan opsi MCP ke versi mayor yang didukung.

## Keamanan

- Memperluas analisis statis untuk perilaku deserialisasi tidak aman dan mencegah aturan YARA khusus yang menggunakan nama aturan bawaan dari difilter pasca dengan salah.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- Suite target dan regresi untuk pemilihan penyedia, baseline yang dikirim, analisis deserialisasi, kontrol pola keamanan, kemasan MCP, dan pemindaian YARA lulus untuk impor yang disiapkan.
- Pemeriksaan lint Ruff, pemeriksaan pemformatan Ruff, dan `git diff --check` lulus untuk setiap impor yang disiapkan.
- Pemeriksaan CI lint, unit, integrasi, Docker smoke, dan Sonar yang diperlukan lulus untuk semua tujuh impor yang diubah.

## Keterbatasan yang Diketahui

- Dukungan Ollama membutuhkan layanan Ollama lokal yang dapat dijangkau; Azure OpenAI dan penyedia OpenAI-compatible generik membutuhkan konfigurasi endpoint dan kredensial spesifik penyedia.

## Referensi

- [GitHub PR #246](https://github.com/NVIDIA/SkillSpector/pull/246)
- [GitHub PR #254](https://github.com/NVIDIA/SkillSpector/pull/254)
- [GitHub PR #339](https://github.com/NVIDIA/SkillSpector/pull/339)
- [GitHub PR #179](https://github.com/NVIDIA/SkillSpector/pull/179)
- [GitHub PR #286](https://github.com/NVIDIA/SkillSpector/pull/286)
- [GitHub PR #364](https://github.com/NVIDIA/SkillSpector/pull/364)
- [GitHub PR #365](https://github.com/NVIDIA/SkillSpector/pull/365)