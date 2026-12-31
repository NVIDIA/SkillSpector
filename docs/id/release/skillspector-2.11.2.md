# SkillSpector v2.11.2

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.11.2.md)

Released: 2026-09-10

## Ringkasan

SkillSpector 2.11.2 memperbaiki kesalahan fatal penghitungan acuan dan beberapa batas statis-parser palsu yang dipicu dokumentasi biasa. Patch ini juga mempertahankan pelaporan analisis tidak lengkap ketika eksekutif yang dipilih saat runtime mencegah rekonstruksi perintah yang tepat.

## Sorotan

- Menyelesaikan penghitungan acuan lengkap ketika label dan tujuan Markdown mengidentifikasi artefak yang sama, atau ketika beberapa artefak yang dirujuk muncul pada satu baris sumber.
- Menghindari batas parser palsu untuk parameter runtime sederhana, pemanggilan keterampilan inline, akses anggota PowerShell, dan prosa kutipan panjang.
- Mempertahankan jalur `printf` dan wrapper yang dipilih saat runtime sebagai sebagian diperiksa.

## Ditambahkan

- None.

## Diubah

- Mencatat kelengkapan cakupan acuan sekali per baris sumber.

## Diperbaiki

- Mende-duplikasi catatan cakupan acuan untuk file, baris, dan target sumber yang sama, mencegah error fatal `unaccounted_work` dari referensi Markdown duplikat.
- Menghitung target acuan yang berbeda pada satu baris sumber tanpa membuat catatan kelengkapan yang bertentangan.
- Membedakan parameter runtime sederhana dari substitusi perintah dan ekspansi parameter kompleks dalam rekonstruksi shell terbatas, termasuk dokumentasi `$ARGUMENTS` inline ([#464](https://github.com/NVIDIA/SkillSpector/issues/464)).
- Menghitung karakter tanpa kutipan terpisah dari rentang kutipan yang sudah dikonsumsi sehingga prosa kutipan panjang tidak menyebabkan batas rentang kata perintah palsu.
- Mempertahankan cakupan sebagian ketika parameter runtime memilih jalur eksekutif `printf`, `command`, `builtin`, atau `env`; basename yang dikenali saja tidak dapat menentukan eksekutif yang akan dijalankan.

## Keamanan

- Temuan keamanan telah diperbaiki.

## Perubahan yang Membingkiri dan Migrasi

- None. Tidak ada konfigurasi baru yang diperlukan.

## Kedaluwarsa

- None.

## Validasi

Diverifikasi secara lokal dengan Python 3.12 dan uv 0.10.10:

- `uv lock --check` — lulus; versi ketergantungan pihak ketiga tidak berubah.
- `uv run --no-sync make test-ci` — 4.013 lulus, 14 dilewati, 38 tidak dipilih, dan 4 kegagalan yang diharapkan.
- `uv run --no-sync make lint` dan `uv run --no-sync make format-check` — lulus.
- Membangun wheel dan distribusi sumber; `twine check` lulus untuk kedua artefak.
- `skillspector --version` — melaporkan `SkillSpector v2.11.2`.
- Dry run helper rilis GitHub menyelesaikan `v2.11.2` dan catatan rilis versi yang cocok.
- Pembuatan gambar Docker dan uji smoke repositori lulus di Linux/arm64, termasuk fixture lokal yang aman dan pemindaian repositori GitHub publik.
- `git diff --check` — lulus.

## Keterbatasan yang Diketahui

- Analisis LLM penuh dan perilaku CI downstream memerlukan validasi di penerapan yang menggunakan rilis ini.

## Referensi

- [GitHub PR #507](https://github.com/NVIDIA/SkillSpector/pull/507)
- [GitHub PR #508](https://github.com/NVIDIA/SkillSpector/pull/508)