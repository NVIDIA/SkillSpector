# SkillSpector v2.5.2

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.5.2.md)

Released: 2026-08-04

## Ringkasan

Patch ini memperkuat batasan pengiriman input, menambahkan pemindaian postur registry MCP, dan meningkatkan akurasi konseling rantai pasokan. Mengurangi juga false positif analisis statis, membuat pelaporan SC4 lebih presisi, dan meningkatkan keandalan pembersihan Windows.

## Sorotan

- Menambahkan penanganan terbatasi untuk URL remote, arsip ZIP, dan repositori Git sebelum konten berukuran besar dapat dimasukkan.
- Menambahkan pemindaian postur registry MCP.
- Menggunakan versi lockfile Python yang tepat saat menyelesaikan konsultasi OSV dan melaporkan kerentanan SC4 hanya saat terverifikasi.

## Ditambahkan

- Pemindaian postur registry MCP.

## Diubah

- Menetapkan versi dependensi yang digunakan oleh alur kerja dan image dasar Docker untuk build yang lebih dapat direproduksi.
- Menautkan pipeline Keterampilan Terverifikasi dan dokumentasi yang dihosting.

## Diperbaiki

- Menolak input remote, arsip, dan repositori berukuran besar secara aman dan membersihkan file sementara ketika ingest ditolak.
- Mengurangi false positif dari prose instruksional benign, tabel Markdown, sintaks kutip, dan tanda OMS yang valid.
- Menyelesaikan metadata bundel untuk ID endpoint Build NVIDIA yang didukung daripada menggunakan fallback anggaran token generik.
- Membersihkan direktori kerja sementara Windows tanpa mengubah batch sukses menjadi kegagalan.

## Keamanan

- Menerapkan jalur unduhan URL, ekstraksi arsip, dan ingest repositori Git yang terbatas untuk mengurangi risiko kehabisan sumber daya.
- Menggunakan versi Python yang diselesaikan lockfile untuk pencocokan OSV dan menghindari pelaporan kerentanan yang tidak diverifikasi dalam output SC4.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `uv run --locked --extra dev pytest tests/unit/test_input_handler_bounds.py tests/unit/test_input_handler_ssrf.py` — 34 lulus.
- `make test-unit` — lulus untuk setiap pemeriksaan impor yang digabungkan.
- `uv run --locked --extra dev make test-ci` — lulus pada sumber rilis yang dikoreksi.

## Keterbatasan yang Diketahui

- Metadata Build NVIDIA sengaja terbatas pada ID endpoint yang dikonfirmasi pemilik; alias bentuk pendek dan pemetaan yang tidak terbukti terus menggunakan perilaku fallback yang ada.

## Referensi

- `CHANGELOG.md`