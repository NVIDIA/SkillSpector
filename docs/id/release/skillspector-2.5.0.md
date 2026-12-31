# SkillSpector v2.5.0

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.5.0.md)

Released: 2026-07-24

## Ringkasan

SkillSpector 2.5.0 menambahkan pelaporan buku besar inspeksi kanonik sehingga setiap skan dapat menunjukkan apa yang diperiksa, dilewati, gagal, atau dikecualikan. Otomatisasi keamanan yang mengkonsumsi JSON kini dapat membedakan temuan kebijakan normal dari skan yang tidak dijalankan dengan andal.

## Sorotan

- Laporan JSON dan SARIF kini menyertakan informasi kelengkapan eksekusi, status analyzer, dan penjelasan aman untuk pekerjaan yang dilewati atau gagal.
- Konsumen JSON dapat memblokir skan yang tidak lengkap atau gagal sebagai validasi yang berhasil.

## Ditambahkan

- Akuntansi buku besar inspeksi kanonik di seluruh tahap analisis statis dan LLM, termasuk cakupan per-komponen dan catatan di luar lingkup secara eksplisit.
- Kolom kelengkapan eksekusi dalam output JSON dan SARIF sehingga otomatisasi dapat membedakan skan lengkap dari skan parsial atau gagal.
- Status `execution_successful` tingkat atas dan diagnostik `analysis_completeness.ledger_exceptions` dalam output JSON.

## Diubah

- Skan rekursif sekarang mengembalikan kegagalan ketika skan anak gagal, dan menyertakan status anak dalam laporan gabungan.
- CLI keluar dengan kode 2 untuk kegagalan eksekusi atau akuntansi fatal, bahkan ketika laporan JSON dihasilkan.
- Sidik jari baseline menggunakan format versi 2, mengikat temuan yang diterima ke versi scanner, konten sumber, dan bukti temuan lengkap.

## Diperbaiki

- Memperketat penyaringan analisis statis sehingga konteks dokumentasi atau contoh kode tidak dapat secara luas menyekan temuan akses kredensial.
- Meningkatkan penanganan biner dan file besar selama analisis.
- Validator CI dapat melaporkan pengecualian kelengkapan publik yang menjelaskan kegagalan eksekusi yang diblokir.

## Keamanan

- Baseline versi 1 yang mengandung sidik jari ditolak daripada mengizinkan penekanan yang tidak segar atau tidak cukup spesifik. Buat ulang dan tinjau baseline versi 2 setelah upgrade.
- Meningkatkan keamanan pemrosesan analyzer dan konteks build terhadap penanganan input yang tidak aman sambil mempertahankan catatan penekanan yang dapat diperiksa dalam output SARIF.

## Perubahan yang Membingkiri dan Migrasi

- File baseline dengan sidik jari versi 1 tidak lagi diterima. Jalankan `skillspector baseline <path>`, tinjau entri versi 2 yang dihasilkan, dan commit baseline pengganti; baseline versi 1 yang hanya aturan tetap didukung dengan peringatan.
- Integrasi JSON harus memperlakukan output tidak valid atau hilang, kegagalan proses nonzero, atau `execution_successful: false` sebagai error validasi pemblokir dan menampilkan `analysis_completeness.ledger_exceptions` untuk diagnosis. Tetap gunakan temuan HIGH atau CRITICAL untuk kegagalan kebijakan keamanan biasa.

## Kedaluwarsa

- None.

## Validasi

- Pekerjaan CI yang diperlukan: lint, test-unit, test-integration, docker-smoke, dan sonar-scan — lulus.

## Keterbatasan yang Diketahui

- None.

## Referensi

- `CHANGELOG.md`
- `../SUPPRESSION.md`