# SkillSpector v2.5.1

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.5.1.md)

Released: 2026-07-30

## Ringkasan

SkillSpector v2.5.1 memungkinkan pengguna menyesuaikan konkurenitas batch analisis LLM asinkron melalui variabel lingkungan. Ini membantu penyedia yang terbatas rate menghindari lonjakan permintaan sambil mempertahakan perilaku default yang ada dan pengganti per-panggilan yang eksplisit. Menambahkan juga skrip dan dokumentasi persiapan rilis untuk menerbitkan paket SkillSpector ke PyPI.

## Sorotan

- Setel `SKILLSPECTOR_MAX_LLM_CONCURRENCY=1` untuk menyederhanakan permintaan analyzer LLM asinkron untuk penyedia yang terbatas rate.

## Ditambahkan

- `SKILLSPECTOR_MAX_LLM_CONCURRENCY` mengonfigurasi konkurenitas batch LLM asinkron default; nilai kosong atau tidak valid mempertahakan default 10, dan nilai di bawah 1 dibatasi ke 1.

## Diubah

- `LLMAnalyzerBase.arun_batches` sekarang menyelesaikan konkurenitas default dari lingkungan sementara argumen `max_concurrency` yang eksplisit tetap mengambil prioritas.
- Alat rilis sekarang mencakup skrip dan panduan internal untuk mempersiapkan dan memvalidasi rilis paket PyPI.

## Diperbaiki

- None.

## Keamanan

- None.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `uv run pytest tests/nodes/test_llm_analyzer_base.py` — 121 lulus.
- `uv run pytest -q -m 'not integration and not provider' tests` — selesai dengan cache kegagalan kosong.
- `uv run make lint` — lulus.
- `uv run make format-check` — lulus.
- `uv run python release.py --version patch --user keshavp@nvidia.com --release-notes-filepath docs/release/skillspector-2.5.1.md --dry-run` — memvalidasi rencana dan catatan rilis 2.5.1.

## Keterbatasan yang Diketahui

- Batasan rate spesifik penyedia bervariasi; pilih nilai konkurenitas yang sesuai untuk penyedia yang dikonfigurasi.

## Referensi

- `CHANGELOG.md`
- [GitHub PR #305](https://github.com/NVIDIA/SkillSpector/pull/305)