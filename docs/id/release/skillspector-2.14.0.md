# SkillSpector 2.14.0

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.14.0.md)


Rilis ini membawa perbaikan pemeliharaan 2.13 ke garis rilis yang sama dengan pemindai yang ada. Catatan rilis sebelumnya tersedia di samping [catatan rilis 2.13.9](skillspector-2.13.9.md).

## Memindai skill

- Mendeteksi perintah dalam contoh Markdown tertutup dan daftar bersarang sambil menganggap label header tabel sebagai dokumentasi. Mempertahankan lokasi temuan keamanan ketika perintah yang dikutip mengikuti kurung buka.
- Mengikuti nama perintah dan argumen literal yang diteruskan melalui bungkus shell, termasuk saat pekerjaan latar mengubah salinan array miliknya sendiri. Pindai melaporkan inspeksi tidak lengkap saat shell induk dapat mengubah perintah tersebut saat runtime.
- Memeriksa skrip Python tanpa ekstensi dan membedakan contoh Markdown literal dari perintah. Pemindai juga menangani pagar kutip panjang, keluaran shell, dan ekspresi PowerShell dengan pemrosesan terbatas.
- Melaporkan bila isi di dalam arsip tidak dapat diperiksa. Gerbang CLI yang mensyaratkan inspeksi lengkap memperhitungkan batas yang tercapai selama pindai.
- Pemeriksaan instalasi mempertimbangkan temuan kritis yang aktif. Analisis dependensi membedakan paket yang dipbenarkan dan gambar kontainer dan memprioritaskan temuan dari dependensi transitif.

## Menjalankan pemindai

- Pemuatan aturan YARA memperhitungkan waktu CPU, waktu menunggu kunci aturan, dan batas waktu alur secara terpisah. Jeda penjadwalan singkat kini dapat hilang tanpa kehilangan temuan.
- Kontainer pemindai berjalan sebagai pengguna tanpa hak istimewa. Akses Git selama inspeksi dependensi transitif diisolasi, dan koneksi proxy memerlukan verifikasi TLS.
- Resolusi jalur Windows menerapkan pemeriksaan otorisasi pindai. Integrasi Pi menghapuskan output yang sensitif dan memeriksa direktori laporan terpilih saat mempublikasikan laporan.
