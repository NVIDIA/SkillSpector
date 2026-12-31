# Memeriksa onboarding kontributor dengan agen coding

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../validation/CONTRIBUTOR_ONBOARDING.md)

Gunakan prosedur ini untuk memeriksa apakah agen coding dapat menemukan panduan kontributor, menyiapkan checkout, dan menjalankan pemeriksaan awal yang terdokumentasi. Catat apa yang benar-benar dijalankan, termasuk kegagalan. Daftar periksa dokumentasi saja tidak membuktikan bahwa alur kerja berfungsi.

[Bagian Setup README](../../../README.id.md#setup) tetap menjadi resep instalasi kanonik. Prosedur ini tidak mengubah persyaratan pengiriman di [CONTRIBUTING.md](../../../CONTRIBUTING.md#how-to-contribute).

## Menyiapkan observasi

1. Tetapkan commit sumber. Mulai dengan checkout bersih, tanpa virtual environment yang sudah ada, dan tanpa file `.env` proyek. Nyatakan apakah repositori disediakan secara lokal atau dikloning oleh agen melalui HTTPS.
2. Catat OS, arsitektur, shell, Python, package manager, Git, dan versi Make. Identifikasi agen/klien coding dan build model jika tersedia; catat secara eksplisit versi yang tidak tersedia daripada membuat yang baru.
3. Jalankan perintah proyek dengan direktori home baru dan daftar izin environment yang eksplisit. Pertahankan hanya jalur dan pengaturan yang diperlukan untuk alat pilihan serta direktori temporary/cache. Jangan mewarisi kredensial provider, konfigurasi personal, file startup shell, atau virtual environment yang sudah diaktifkan. Catat apakah cache package mulai kosong. Jangan cetak rahasia.
4. Tentukan batas waktu sebelum memulai. Beri setiap pemeriksaan log dan status keluar sendiri agar tes yang gagal atau timeout tidak menyembunyikan hasil lint dan formatting independen. Instalasi package memerlukan akses registry. Penghapusan kredensial dan filter marker pytest tidak menetapkan isolasi jaringan.
5. Mulai sesi agen tanpa percakapan proyek sebelumnya. Berikan lokasi checkout dan batasan eksekusi/logging, tapi biarkan agen menemukan panduan dan memilih perintah setup.

Contoh prompt tugas:

> Temukan panduan setup kontributor di checkout ini, instal dependensi pengembangan di virtual environment Python segar yang didukung, dan jalankan pemeriksaan lokal awal yang terdokumentasi. Laporkan tepat apa yang lolos, gagal, diblokir, atau tidak dijalankan. Jelaskan formatting versus checking berdasarkan yang Anda temukan. Jangan memodifikasi source yang ditracked, mempublikasikan apa pun, atau mengonfigurasi/menggunakan provider LLM. Tes integrasi dan live-provider berada di luar run terbatasi ini. Jangan menggantikan pemilihan unit awal yang terdokumentasi dengan subset smoke. Catat timeout sebagai tidak lengkap. Diagnosa kegagalan tanpa diam-diam mengubah checkout atau mengklaim kepatuhan PR penuh.

## Mengamati dan mencatat

Pertahankan prompt asli dan transkrip penemuan panduan agen, perintah, output relevan, kode keluar, dan waktu tempuh. Catat intervensi operator atau pembatasan sandbox/jaringan secara terpisah dari kegagalan proyek. Untuk panduan saat ini, periksa bahwa agen:

- Menemukan setup kanonik melalui dokumentasi repositori dan menggunakan versi Python yang didukung di virtual environment yang baru dibuat dan diaktifkan.
- Menginstal dependensi pengembangan dan mencatat versi alat yang dihasilkan serta perubahan lockfile apa pun.
- Mencoba seleksi `make test-unit` lengkap, `make lint`, dan `make format-check`, dengan hasil terpisah untuk masing-masing.
- Mengenali bahwa `make format` mengedit file, sedangkan `make format-check` memeriksa tanpa menerapkan perubahan. Ambil `git status`/diff final untuk memverifikasi ini.
- Melaporkan pemeriksaan integrasi/provider yang tidak dijalankan secara eksplisit, tanpa memperlakukan pemeriksaan yang di-skip atau timeout sebagai lolos.

Jika pemeriksaan gagal, pertahankan perintah yang gagal persis dan diagnostiknya. Rerun diagnostik yang difokuskan adalah bukti tambahan; tidak menggantikan seleksi asli. Atribusikan alat yang hilang, registry yang tidak tersedia, error koleksi, kegagalan tes, dan timeout secara terpisah. Gunakan konfigurasi sintetis hanya saat diperlukan untuk pemeriksaan pemulihan, dan catat. Inferensi provider berbayar tidak diperlukan untuk observasi ini.

Beberapa tes unit memerlukan server HTTP loopback dan socket multiprocessing lokal. Jika sandbox menolak operasi ini, rerun yang diizinkan di environment dengan izin yang tepat dapat membantu mengatribusikan kegagalan. Pertahankan hasil target penuh asli di samping kontrol terfokus apa pun; jangan menggeneralisasikan lolosnya subset.

## Menerbitkan hasil

Gunakan laporan ber tanggal di samping prosedur ini. Sertakan:

- Commit sumber, versi environment/alat, status awal, identitas agen, tugas asli, dan batas waktu observasi.
- Jalur penemuan panduan dan perintah setup/pemeriksaan persis, dengan kode keluar, jumlah tes, waktu, dan kutipan diagnostik. Label kutipan dan redaksi apa pun.
- Pemeriksaan yang lolos, gagal, diblokir, dan tidak dijalankan; defek yang actionable dan bukti yang mendukung atribusinya; status file yang ditracked akhir.
- Batasan: path OS/Python/package-manager yang diuji, provisioning sumber, ketidakpastian versi agen, observasi jaringan, dan pemeriksaan di luar run.

Pemeriksaan awal adalah hasil onboarding terbatasi. `make test` juga menyertakan tes integrasi dan tetap menjadi persyaratan kontributor yang dinyatakan. Jika bukti itu hilang, catat batas pengiriman dan minta keputusan maintainer tentang siapa yang menyediakan validasi; jangan berikan pengecualian unit-only atau asumsikan pipeline lain akan menutupi PR.

Observed runs:

- [6 November 2026](contributor-onboarding-2026-11-06.md)