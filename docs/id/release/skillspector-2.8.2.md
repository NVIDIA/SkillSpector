# SkillSpector v2.8.2

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.8.2.md)

Released: 2026-08-07

## Ringkasan

Patch rilis ini meningkatkan ketahanan analisis racun alat MCP ketika model mengembalikan respons terstruktur yang rusak. Analisis yang terpengaruh diulang melalui siklus analisis terstruktur tertipe bersama daripada menyebabkan kegagalan skan segera.

## Sorotan

- Pemeriksaan TP4 racun alat MCP sekarang menggunakan siklus analisis terstruktur tertipe bersama.

## Ditambahkan

- None.

## Diubah

- Respons terstruktur TP4 divalidasi melalui skema tertipe dengan perilaku isolasi per-batch yang sama seperti analyzer LLM lainnya.

## Diperbaiki

- Respons model yang rusak dalam pemeriksaan racun alat MCP dicoba ulang sekali kemudian diisolir ke batch yang terpengaruh.

## Keamanan

- None.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `git diff --check -- docs/release/skillspector-2.8.2.md` — lulus.

## Keterbatasan yang Diketahui

- None.

## Referensi

- `CHANGELOG.md`