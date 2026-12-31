# SkillSpector v2.9.2

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.9.2.md)

Released: 2026-08-10

## Ringkasan

Patch rilis ini membuat penanganan respons terstruktur LLM lebih tahan terhadap payload yang rusak sementara. Melakukan percobaan ulang validasi dan kegagalan parsing output terstruktur dengan backoff terbatasi sambil mempertahakan isolasi batch yang fail-closed setelah anggaran percobaan ulang kehabisan.

## Sorotan

- Kegagalan respons terstruktur LLM sekarang menerima percobaan ulang terbatas sebelum batch diisolir.

## Ditambahkan

- None.

## Diubah

- Menerapkan kebijakan percobaan ulang respons terstruktur terpusat ke analyzer semantik, meta-analyzer, TP4, dan jalur pengisian ulang.

## Diperbaiki

- Mencegah respons terstruktur yang rusak sementara dari segera kehabisan batch LLM yang diperlukan.

## Keamanan

- None.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `git diff --check release/2.9.1..origin/main` — lulus.
- CI otomatis — pemeriksaan lint, unit, integrasi, dan Docker smoke lulus; analisis Sonar berhasil.

## Keterbatasan yang Diketahui

- Permintaan masih gagal secara tertutup setelah anggaran percobaan ulang terbatasi kehabisan.

## Referensi

- `CHANGELOG.md`