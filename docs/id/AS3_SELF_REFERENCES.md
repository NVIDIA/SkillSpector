# Referensi skill saat ini (AS3)

AS3 mendeteksi akses ke skill lain yang terpasang. Rujukan harfiah ke skill yang
sedang dipilih, seperti `skills/example-skill/SKILL.md`, ditanggalkan ketika
scanner dapat menetapkan identitas skill itu dari input yang dipilih.

Resolusi input mempertahankan satu identitas melewati materialisasi sementara:

| Input yang dipilih | Identitas |
| --- | --- |
| Direktori skill lokal | Basename direktori yang telah resolusi |
| Repositori Git | Basename repositori dari URL input yang berhasil di-clone |
| Berkas `SKILL.md` lokal | Basename direktori induk absolut dari file aslinya |
| Arsip dengan satu direktori skill luar | Basename direktori luar yang dipertahankan |
| ZIP lokal datar | Nama berkas arsip yang dipilih tanpa `.zip` |

Misalnya, `example-skill.zip` datar yang berisi `SKILL.md` dengan
`name: example-skill` mempertahankan identitas itu setelah diekstrak ke direktori
sementara `extracted`. `download.zip` yang berisi direktori `example-skill/` memakai
nama direktori yang terkandung. Nama berkas arsip tidak menjadi identitas kedua
untuk direktori skill yang dipertahankan.

Nama manifen harus cocok dengan identitas yang dipilih bila ada. Nama itu tidak
sendirinya mengizinkan penangkapan (suppression): mengubah `name` menjadi nama skill
teman tidak boleh menyembunyikan rujukan ke teman tersebut. Variasi huruf besar/kecil
dan garis bawah/hyphen tetap berbeda. Jalur yang disamarkan, enumerasi eksplisit,
AS1, dan AS2 mempertahankan perilaku deteksi yang ada. Penyaringan terjadi sebelum
anggaran temuan dan pemancaran ledger inspeksi.

Direktori staging eksternal yang diganti namanya, URL unduh langsung yang ambigu,
atau arsip unduh datar mungkin tidak memadai bukti provenance untuk menetapkan nama
skill. Input seperti ini mempertahankan temuan AS3. Segmen jalur URL dapat mewakili
nama repositori atau referensi Git yang mengandung garis miring, sehingga tidak
ditebak sebagai nama alias skill. Integrasi sebaiknya mempertahankan nama direktori
skill yang dipilih atau menyediakan input yang didukung aslinya kepada scanner.