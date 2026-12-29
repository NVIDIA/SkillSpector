# SkillSpector v2.9.3

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.9.3.md)

Released: 2026-08-11

## Ringkasan

Patch ini membuat respons terstruktur LLM yang rusak non-fatal selama analisis. Pekerjaan analisis yang terpengaruh sekarang dicatat sebagai dilewati sehingga laporan dengan jelas menunjukkan hasil yang menurun dan tidak lengkap sambil mempertahakan output analisis yang tersisa.

## Sorotan

- Meningkatkan ketahanan terhadap respons terstruktur yang rusak dari analyzer LLM tanpa menyelimuti hasil analisis yang terpengaruh.

## Ditambahkan

- None.

## Diubah

- Penanganan status buku besar inspeksi dan analyzer secara konsisten mewakili batch respons terstruktur yang rusak sebagai dilewati dan degradasi daripada gagal.

## Diperbaiki

- Pertemukan temuan input dan provenance analisis yang tidak lengkap ketika respons terstruktur yang rusak kehabisan penanganan percobaan ulang.

## Keamanan

- None.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `uv run --locked --extra dev pytest tests/nodes/test_llm_analyzer_base.py tests/nodes/test_meta_analyzer.py tests/nodes/test_finalize_inspection_ledger.py tests/test_inspection_ledger.py tests/test_mcp_tool_poisoning.py` — lulus.

## Keterbatasan yang Diketahui

- Respons terstruktur yang rusak tetap tidak tersedia untuk analisis; rilis ini menampilkan dampaknya sebagai tidak lengkap daripada menghasilkan temuan untuk pekerjaan yang terpengaruh.

## Referensi

- `CHANGELOG.md`