# SkillSpector v2.5.3

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.5.3.md)

Released: 2026-08-04

## Ringkasan

Patch rilis ini meningkatkan akurasi dan konsistensi analisis statis. Mengurangi false positif untuk pola eksekusi ekspresi reguler JavaScript dan TypeScript dan berbagi parsing Python AST di seluruh langkah analisis terkait.

## Sorotan

- Hindari false positif dari panggilan `RegExp.exec` JavaScript dan TypeScript dalam analisis penanganan output.
- Gunakan kembali parsed Python AST di seluruh langkah analisis untuk deteksi pembacaan lingkungan yang lebih konsisten.

## Ditambahkan

- Infrastruktur parsing Python AST bersama untuk langkah analisis yang memeriksa file sumber yang sama.

## Diubah

- Deteksi pembacaan lingkungan dan analisis statis terkait sekarang menggunakan kembali informasi sumber Python yang di-parse ketika tersedia.

## Diperbaiki

- Jangan mengklasifikasikan panggilan `exec` ekspresi reguler JavaScript dan TypeScript sebagai penanganan output yang tidak aman.

## Keamanan

- None.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `git diff --check c4eaaa467f192e46258aa615dc5447e3647e7fa6...HEAD` — lulus untuk setiap PR yang diimpor.
- CI validasi untuk impor GitHub PR [#341](https://github.com/NVIDIA/SkillSpector/pull/341) dan [#332](https://github.com/NVIDIA/SkillSpector/pull/332) — lulus.

## Keterbatasan yang Diketahui

- None.

## Referensi

- [GitHub PR #341](https://github.com/NVIDIA/SkillSpector/pull/341)
- [GitHub PR #332](https://github.com/NVIDIA/SkillSpector/pull/332)
- `CHANGELOG.md`