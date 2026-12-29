# Gambar dokumentasi pasif

Format gambar yang tidak didukkan tidak dengan sendirinya membuktikan pengelakan
analisis. SkillSpector menjaga keterbatasan cakupan gambar tetap terlihat sambil
menghilangkan AE1 yang hanya berbasis format untuk gambar dokumentasi yang sudah
didekati positif dengan bytes yang dikonfirmasi. Temuan independen dan kegagalan
analisis yang nyata tetap menghalangi.

Dua bentuk referensi didukung:

- Gambar Markdown yang merender, seperti `![Overview](assets/overview.png)`.
- Paragraf tunggal tanpa indentasi seperti ``Asset: `assets/overview.png`.``
  Label yang didukung adalah Asset, Image, Illustration, Diagram, Figure,
  Screenshot, Photo, dan Picture, tidak peka huruf besar/kecil. Label harus diikuti
  titik dua dan satu literal jalur `.png`, `.jpg`, atau `.jpeg` dalam satu tanda
  backtick. Titik akhir bersifat opsional. Batas paragraf kosong wajib ada.

Bentuk deklarasi memiliki jenis referensi `documentation_image` yang terpisah.
Deklarasi dan referensi JPEG yang baru didukung membawa ikatan `source_sha256`.
Finalisasi memverifikasi bytes sumber, posisi, peran, dan target secara persis
lagi, dengan ekstraksi referensi yang terjangkau dan lengkap. Kontrak PNG yang
sudah ada tidak berubah. Lanjutan frontmatter, daftar, atau blok kutipan, kode
bertingkas atau berindentasi, HTML, rentang kode terbuka, paragraf perintah,
jalur ganda, dan pemisah yang tidak cocok tidak memenuhi syarat. Penggunaan yang
eksekutif mandiri atau ambigu terhadap target yang sama tetap mempertahankan AE1,
termasuk saat catatan referensi publik hilang tetapi sumber kanonik tetap memuat
penggunaan tersebut. Jalur biasa yang dikutip dan tautan Markdown tidak memperoleh
kebijakan ini.

Dukungan PNG tetap format terbatas tanpa interlacing yang ada dengan panjang chunk,
CRC, dan susunan scanline terdekode terverifikasi. Dukungan JPEG adalah subset JFIF
baseline yang konservatif dengan struktur marker, tabel, frame, scan, blok Huffman,
dan padding terminal yang terverifikasi. Metadata seperti COM atau EXIF, mode pengodean
yang tidak didukung, data yang rusak, dan byte trailing tidak memenuhi syarat.
Validasi struktural tidak memeriksa isi yang ditrender, melakukan OCR, atau
menetapkan bahwa makna gambar aman.

Bytes kanonik yang lengkap harus cocok dengan ukuran dan akhiran aset yang ditemukan.
Bukti inspeksi yang campur, fatal, hilang, atau terpotong mencegah pengecualian ini.
Korekonfirmasi sumber di-cache per sumber dan dibatasi oleh pagu bersama 1.000.000
byte, 16 sumber, dan 2 detik. Bukti format di-cache per aset dan dibatasi 256
percobaan, input terenkode 128 MiB, dan 2 detik, tambahan dari batas deterministik
masing-masing format. Percobaan yang gagal mengonsumsi pagu itu. Bukti yang habis
mempertahankan AE1 dan bukti cakupan yang tidak lengkap asli.

Kebijakan ini **tidak** menandai bytes gambar sebagai sepenuhnya diperiksa atau
mengubah `partial` native ke status lain. Konsumen dapat menerima keterbatasan gambar
pasif yang dikonfirmasi sebagai saran; mereka tetap harus mempertimbangkan temuan dan
batasan lain. Penyelesaian native dan keputusan penerimaan konsumen tetap sinyal
yang terpisah.