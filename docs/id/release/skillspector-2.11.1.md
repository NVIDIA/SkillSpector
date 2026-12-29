# SkillSpector v2.11.1

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.11.1.md)

Released: 2026-09-07

## Ringkasan

SkillSpector 2.11.1 menaikkan batas waktu agregat pemindaian default dari 60 detik ke 600 detik dan membuatnya dapat dikonfigurasi, sehingga pemindaian valid yang lebih besar tidak akan kehabisan waktu di bawah anggaran alur kerja 1 menit sebelumnya. Rilis patch ini juga mencakup perbaikan keakuratan analisis keamanan yang digabung sejak 2.11.0.

## Sorotan

- Memberikan pemindaian langsung, rekursif, transitif, dan multi-keterampilan batas waktu alur kerja agregat 600 detik secara default.
- Mengizinkan operator menetapkan batas waktu positif dan terbatas dengan `SKILLSPECTOR_MAX_WORKFLOW_SECONDS` sambil mempertahankan default aman untuk nilai tidak valid.
- Mempertahankan klasifikasi temuan keamanan selama deduplikasi tampilan pemindaian dan laporan, serta memperkuat deteksi instruksi yang disembunyikan.

## Ditambahkan

- Menambahkan `SKILLSPECTOR_MAX_WORKFLOW_SECONDS` sebagai setelan lingkungan opsional untuk batas waktu alur kerja agregat.

## Diubah

- Menaikkan default batas waktu alur kerja dan traversal transitif dari awal ke akhir dari 60 detik ke 600 detik.
- Menerapkan batas waktu yang dikonfigurasi secara konsisten di seluruh jalur analisis CLI langsung, rekursif, transitif, dan multi-keterampilan.
- Menegakkan `SKILLSPECTOR_MAX_LLM_CONCURRENCY` di semua analyzer LLM yang berjalan bersamaan alih-alih secara terpisah di dalam setiap analyzer.

## Diperbaiki

- Mencegah terminasi alur kerja terlalu awal untuk pemindaian yang secara sah membutuhkan lebih dari satu menit.
- Memparsing deklarasi `allowed-tools` yang dipisah spasi tanpa menghasilkan false positif least-privilege.
- Menormalkan teks instruksi yang disembunyikan yang terbatas dan fail-closed ketika obfuscation antar-karakter mencegah interpretasi lengkap.
- Membedakan temuan aman dan tidak aman ketika berbagi sidang fingerprint aturan sehingga deduplikasi tidak dapat membuang atau salah klasifikasi bukti keamanan.

## Keamanan

- Mempertahankan klasifikasi dan bukti terbatas dalam identitas temuan di berbagai proyeksi: mentah, ternormalkan, kontinuitas, laporan, JSON, dan SARIF.
- Mendeteksi instruksi relevan keamanan yang disembunyikan dengan karakter yang diabaikan secara default atau pemisah antar-karakter yang terbatas, sambil mempertahankan kontrol multi-bahasa, tanda baca, URL, email, tabel, dan kode yang bersih.
- Membatasi total permintaan LLM yang berjalan bersamaan di analyzer yang berbagi event loop dan batas yang dikonfigurasi, memperbaiki perilaku dengan penyedia yang membatasi laju.

## Perubahan yang Membingkiri dan Migrasi

- None. Pengguna yang ada otomatis menerima default 600 detik.
- Penerapan yang memerlukan batas waktu agregat berbeda dapat menetapkan `SKILLSPECTOR_MAX_WORKFLOW_SECONDS` ke bilangan detik positif dan terbatas. Nilai tidak valid, nol, negatif, tak hingga, dan NaN mempertahankan default 600 detik.

## Kedaluwarsa

- None.

## Validasi

- `uv lock --check` — lulus.
- `uv run --no-sync pytest -q` — 3.985 lulus, 14 dilewati, 38 tidak dipilih, dan 4 kegagalan yang diharapkan.
- `uv run --no-sync ruff check src/ tests/ scripts/` — lulus.
- `uv run --no-sync ruff format --check src/ tests/ scripts/` — 201 file sudah terformat.
- Membangun wheel dan distribusi sumber; `twine check` lulus untuk kedua artefak.
- `skillspector --version` — melaporkan `SkillSpector v2.11.1`.
- Dry run helper rilis GitHub menyelesaikan tag `v2.11.1` dan catatan rilis versi yang cocok.
- `git diff --check` — lulus.

## Keterbatasan yang Diketahui

- Batas waktu adalah plafon agregat, bukan jatah per analyzer. Semua pekerjaan dalam pemindaian langsung atau rekursif berbagi anggaran yang dikonfigurasi.
- Mengubah `SKILLSPECTOR_MAX_WORKFLOW_SECONDS` membutuhkan proses SkillSpector baru karena setelan ini diselesaikan ketika modul estado alur kerja diimpor.
- Tenggat permintaan spesifik penyedia dan plafon byte, artefak, dan analyzer yang deterministik tetap dijalankan secara independen.

## Referensi

- [GitHub PR #330](https://github.com/NVIDIA/SkillSpector/pull/330)
- [GitHub PR #401](https://github.com/NVIDIA/SkillSpector/pull/401)
- [GitHub PR #408](https://github.com/NVIDIA/SkillSpector/pull/408)
- [GitHub PR #462](https://github.com/NVIDIA/SkillSpector/pull/462)
- [GitHub PR #468](https://github.com/NVIDIA/SkillSpector/pull/468)