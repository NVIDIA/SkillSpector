# SkillSpector v2.9.6

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.9.6.md)

Released: 2026-08-18

## Ringkasan

SkillSpector 2.9.6 meningkatkan akurasi akses kredensial PE3 untuk dokumentasi OAuth. Mengbedaikan penggunaan kata benda gabungan `access token` dan `access tokens` dari instruksi yang mengakses kredensial, menghapus false positif HIGH-severitas tanpa melemahkan deteksi akses kredensial yang dapat ditindaklanjuti.

## Sorotan

- Menghentikan penandaan entri glosarium OAuth biasa, deskripsi nilai kembali, perilaku penarikan kembali, pedoman penyimpanan, dan tabel token yang didukung sebagai temuan akses kredensial.
- Mempertahankan temuan PE3 untuk instruksi akses imperatif dan modali, sumber kredensial sensitif, dan tindakan salin, kirim, pos, bocor, dan eksfiltrasi.

## Ditambahkan

- Menambahkan cakupan regresi benign dan adversarial untuk terminologi OAuth dalam tabel Markdown, judul, klausul lebih lanjut, navigasi URL, infleksi tindakan, dan alur token HTTP POST.

## Diubah

- Mengklasifikasi terminologi `access token` berbentuk kata benda dalam dokumentasi menggunakan konteks gramatikal yang dibatasi daripada allowlist siklus OAuth yang sempit.

## Diperbaiki

- Mencegah terminologi OAuth biasa dalam dokumentasi dari menghasilkan temuan PE3 HIGH-severitas sambil mempertahankan temuan untuk tindakan akses kredensial yang tersemat atau berdekatan dengan prose benign.

## Keamanan

- Menjaga pengecualian dokumentasi OAuth fail-closed ketika konteks yang dibatasi mengandung tindakan kredensial atau sumber sensitif.

## Perubahan yang Membingkiri dan Migrasi

- None.

## Kedaluwarsa

- None.

## Validasi

- `uv run pytest -q tests/unit/test_patterns.py tests/nodes/analyzers/test_binary_and_pe3_filtering.py tests/nodes/analyzers/test_static_runner_filtering.py` — 204 lulus.
- `uv run pytest -q --ignore=tests/unit/test_input_handler.py --ignore=tests/unit/test_input_handler_ssrf.py` — 2.158 lulus, 13 dilewati, dan 4 kegagalan yang diharapkan.
- `uv run ruff check src/ tests/` — lulus.
- `uv run ruff format --check src/ tests/` — lulus.

## Keterbatasan yang Diketahui

- Pengecualian dokumentasi sengaja terbatas pada file Markdown dan teks di jalur dokumentasi yang dikenali; jenis file dan lokasi lainnya terus menggunakan aturan PE3 yang lebih ketat.

## Referensi

- [GitHub PR #392](https://github.com/NVIDIA/SkillSpector/pull/392)