# SkillSpector v2.9.1

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.9.1.md)

Released: 2026-08-10

## Ringkasan

Patch rilis ini meningkatkan ketahanan terhadap kegagalan koneksi penyedia LLM sementara selama analisis. Menggunakan percobaan ulang terbatas dan mencatat alasan kegagalan batch yang lebih jelas ketika percobaan ulang tidak dapat memulihkan.

## Sorotan

- Menambahkan percobaan ulang terbatas untuk kegagalan koneksi penyedia LLM sementara sambil mempertahakan pelaporan kegagalan batch per-batch.

## Ditambahkan

- Buku besar inspeksi membedakan respons terstruktur LLM yang rusak dari percobaan ulang koneksi yang kehabisan.

## Diubah

- Klien OpenAI dan Anthropik yang didukung menggunakan anggaran percobaan ulang native terbatas yang sama, sementara penyedia lainnya mendapatkan jadwal percobaan ulang fallback yang sama ketika berlaku.

## Diperbaiki

- Kegagalan koneksi LLM sementara tidak lagi mengakhiri batch sebelum anggaran percobaan ulang yang dikonfigurasi kehabisan.

## Keamanan

- None.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `uv run --locked --extra dev pytest tests/nodes/test_llm_analyzer_base.py tests/nodes/test_meta_analyzer.py` — lulus.
- `GitLab main pipeline 61992428` — lulus.
- `git diff --check release/2.9.0..68c7a026d4b2d574b63019ceacd8fe8d7caa35db` — lulus.

## Keterbatasan yang Diketahui

- Percobaan ulang terbatas pada kegagalan koneksi penyedia LLM sementara; kegagalan penyedia lainnya gagal segera.

## Referensi

- `CHANGELOG.md`