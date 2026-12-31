# SkillSpector v2.9.4

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.9.4.md)

Released: 2026-08-12

## Ringkasan

Patch ini memperkuat penanganan aman SkillSpector terhadap permintaan MCP dan konten keterampilan yang tidak dipercaya, sambil menambahkan cakupan deteksi injeksi prompt dan rantai pasokan yang lebih luas. Meningkatkan pedoman izin, mengirim panduan Skill Inspector pendamping, dan menyegarkan dokumentasi proyek.

## Sorotan

- Server MCP yang diekspos HTTP sekarang menolak target skan lokal yang dikendalikan pemanggil dan direktori aturan YARA lokal sambil mempertahankan skan lokal untuk penggunaan stdio terpercaya.
- Deteksi upaya injeksi prompt padding spasi dan kode byte Python yang dikirimkan, dengan peningkatan skor risiko minimum untuk temuan berdampak tinggi.

## Ditambahkan

- Menambahkan deteksi padding spasi yang digunakan untuk menyembunyikan instruksi injeksi prompt.
- Menambahkan temuan SC8 HIGH ketika keterampilan mengirim kode byte Python atau konten `__pycache__`.
- Menambahkan panduan keterampilan pendamping Skill Inspector.

## Diubah

- Treat `allowed-tools` sebagai petunjuk izin least-privilege dalam remediasi dan dokumentasi.
- Menambahkan badge OpenSSF Scorecard ke dokumentasi proyek.

## Diperbaiki

- Menolak target skan sistem berkas lokal dan direktori aturan YARA lokal untuk transportasi HTTP MCP, mencegah pemanggil remote dari memilih jalur host scanner.
- Menolak konten keterampilan yang disimbolkan selama penemuan dan menonaktifkan materiasi simbol Git saat mengkloning repositori input.
- Memastikan temuan berdampak tinggi menerima skor risiko minimum yang sesuai.

## Keamanan

- Meningkatkan keamanan transportasi HTTP MCP terhadap akses jalur lokal dan memperkuat penanganan konten keterampilan terhadap traversal simbol.

## Perubahan yang Membingkiri dan Migrasi

- Klien HTTP MCP tidak lagi dapat memindai jalur sistem berkas lokal atau menyediakan direktori aturan YARA lokal. Gunakan repositori remote atau URL untuk permintaan HTTP; gunakan transportasi stdio terpercaya untuk skan lokal.

## Kedaluwarsa

- None.

## Validasi

- CI merge-request GitLab internal lulus pemeriksaan lint, unit, integrasi, Docker smoke, dan analisis Sonar untuk enam perubahan publik yang diimpor.
- `uv run --locked --extra dev pytest -q tests/unit/test_mcp_server.py` — 26 lulus untuk remediasi transportasi HTTP MCP.

## Keterbatasan yang Diketahui

- Transportasi HTTP MCP sengaja menolak input sistem berkas lokal; ini adalah batas keamanan bukan kemampuan scanner yang tidak didukung.

## Referensi

- `CHANGELOG.md`