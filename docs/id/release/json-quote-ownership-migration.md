# Peningkatan kepemilikan kutipan JSON

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/json-quote-ownership-migration.md)

Status: perubahan yang belum dirilis setelah dasar 2.12.0. Versi rilis akan ditetapkan
selama persiapan rilis; catatan ini tidak mendeskripsikan perilaku 2.12.0 yang sudah
diterbitkan.

Kepemilikan kutipan JSON mendukung kandidat lengkap hingga 131,072 karakter sumber
mentah. Nilai di atas batas lama 65,536 karakter menggunakan validasi sintaks
iteratif tanpa alokasi objek terdekode. Jika tidak demikian, contoh valid yang didukung
oleh karena itu dapat berubah dari analisis tidak lengkap dengan keluar CLI ketat kode 1
menjadi analisis lengkap dengan keluar kode 0. Semua analisis lain harus tetap berhasil.

Jalur decoder yang lebih kecil, batas frontmatter, jendela analisis, dan gerbang
runtime mempertahankan konstrain yang ada. Kepemilikan struktural tidak menghapus
perintah atau instruksi di dalam string dari analisis. Parsing perintah yang tidak
didukung atau rekonstruksi instruksi tetap eksplisit tidak lengkap.

Ketidakpastian yang terbatas ukuran dan tersisa melaporkan `json_quote_ownership_limit`
beserta koordinat sumber dan batas saat ini. Konsumen yang menyebutkan kode alasan
harus mengenali alasan tersebut dan menolak laporan tidak lengkap apa pun nama
alasan itu. Jangan menambahkan alasan generik duplikat hanya untuk memenuhi
predikat lama.

Tetapkan ekspektasi dan kegagalan berbasis ukuran yang historis sebagai bukti kompatibilitas
berversi. Kontrak penerus dapat menuntut kelengkapan untuk kasus netral
65,537 karakter yang sebelumnya ditolak dan memindahkan kontrol penolakan ke
131,073 karakter. Ini migrasi masukan yang didukung secara eksplisit, bukan pengulangan
retrospektif untuk oracle lama. Persyaratan kelengkapan yang diharapkan yang ada
tidak boleh dilemahkan.

Lihat [Batas kepemilikan kutipan JSON](../ANALYSIS_RESOURCE_BOUNDS.md#json-quote-ownership)
untuk aturan penghitungan, anggaran validasi, keterbatasan tersisa, dan perbaikan.