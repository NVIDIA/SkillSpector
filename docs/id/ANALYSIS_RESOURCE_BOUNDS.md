# Batas Sumber Analisis

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../ANALYSIS_RESOURCE_BOUNDS.md)

SkillSpector menerapkan plafon sumber deterministik pada paket skill yang tidak terpercaya. Plafon adalah batas keamanan, bukan daftar yang diizinkan, dan bukan bukti bahwa bagian yang diperiksa bersih. Bila plafon yang relevan tercapai, scanner mencatat keterbatasan itu dan melaporkan analisis parsial.

Nilai di bawah adalah default implementasi. MiB berarti 1,048,576 byte.

## Inspeksi dependensi npm terkunci

`--inspect-dependencies` menambahkan pengambilan yang dibatasi dan pekerja statis terpisah untuk setiap artefak terkunci yang didukung dan tervalidasi integritas. Pengunduhan dan byte tar yang di-decompres keduanya mengonsumsi anggaran byte alur kerja bersama yang tersisa. Waktu runtime pekerja, memori, keluaran, jumlah member, ekspansi, dan ukuran sumber memiliki batas mandiri. Kegagalan dan konten yang tidak didukung tetap di ledger kelengkapan. Lihat [batas inspeksi dependensi dan platform yang didukung](DEPENDENCY_CONTENT_INSPECTION.md).

## Penemuan dan materialisasi paket

| Sumber daya | Plafon | Cakupan |
|---|---:|---|
| Entri yang ditemukan | 10.000 | Satu paket skill |
| Entri yang diproduksi dari satu direktori | 10.000 | Satu direktori |
| Kedalaman penjelasan filesystem | 64 | Satu paket skill |
| Waktu penemuan | 30 detik | Satu paket skill |
| Byte sumber kanonik yang di-cache | 64 MiB | Berkas biasa dan anggota bertingkat yang di-ekspansi digabung |
| Byte yang di-cache dari satu artefak filesystem | 16 MiB | Satu artefak |
| Waktu alur kerja ujung ke ujung | 1080 detik | Satu eksekusi graf |
| Waktu pemrosesan kache dan konteks | 60 detik | Satu paket skill, dalam tenggat alur kerja |

Kapasitas kerja inspeksi yang dipertahankan dapat disesuaikan sebelum memulai scanner:

| Variabel lingkungan | Default | Maksimum | Unit |
|---|---:|---:|---|
| `SKILLSPECTOR_MAX_INSPECTION_LEDGER_EVENTS` | 100.000 | 1.000.000 | Rekening kerja |
| `SKILLSPECTOR_ARCHIVE_MAX_MEMBERS` | 4.096 | 10.000 | Anggota di seluruh arsip |
| `SKILLSPECTOR_ARCHIVE_MAX_MEMBER_BYTES` | 1.000.000 | 16 MiB | Byte dalam satu anggota arsip yang di-ekspansi |
| `SKILLSPECTOR_MAX_PYTHON_AST_SOURCE_CHARS` | 1.000.000 | 8.000.000 | Karakter dalam satu sumber Python |
| `SKILLSPECTOR_TP4_MAX_FILES` | 128 | 10.000 | Berkas yang diterima TP4 |
| `SKILLSPECTOR_TP4_MAX_FILE_CODE_BYTES` | 1 MiB | 16 MiB | Byte UTF-8 dalam satu sumber TP4 |
| `SKILLSPECTOR_TP4_MAX_TOTAL_CODE_BYTES` | 4 MiB | 64 MiB | Byte sumber UTF-8 yang diterima TP4 |
| `SKILLSPECTOR_TP4_MAX_TOTAL_INPUT_BYTES` | 4 MiB | 64 MiB | Semua byte pesan TP4 yang diserialkan |

Nilai harus bilangan desimal positif; setelan byte memakai byte, bukan sufiks MiB. Nilai
tidak diatur atau kosong mempertahankan default. Nilai tidak valid atau di luar rentang
memperingati tanpa mencatat nilai yang diberikan dan mempertahankan default. Setelan dibaca
saat impor dan memerlukan restart proses. Ledger yang lebih besar mempertahankan hasil
analitik independen untuk setiap artefak; batas keluaran temuan publik tetap 10.000. Semua
batas lain tetap berlaku, termasuk tenggat alur kerja bersama, anggaran sumber/byte tersisa,
anggaran kache AST Python, anggaran token per permintaan, batas batch TP4, rasio ekspansi
arsip, kedalaman, dan waktu inspeksi. Menaikkan kapasitas tidak menjamin penyelesaian;
pekerjaan yang dihilangkan tetap secara eksplisit tidak lengkap. Setelan AST Python yang
lebih besar dapat menaikkan memori puncak meskipun karakter sumber ter-cache tetap terbatas.

Plafon 64 MiB memperhitungkan byte asli kanonik yang dipertahankan untuk analisis. Teks terdekode
lokal dan teks yang aman bagi LLM hanya diturunkan dari byte terbatas itu; mereka tidak memberi
izin anggaran pembacaan sumber lain. Byte asli persis dari anggota bertingkat yang dapat dibaca
mengonsumsi sisa anggaran 64 MiB yang sama. Plafon byte ini batas akuntansi input, bukan janji
bahwa overhead objek Python atau penyimpanan Unicode terdekode menempati jumlah memori yang
persis sama.

Berkas lebih besar dari 16 MiB menerima proyeksi lokal terbatas dan disposition inventaris
`partial`. Mereka tidak dikirim ke model eksternal. Analisis leksikal statis memakai jendela
256.000 karakter dengan overlap 8.192 karakter. Tampilan keamanan berbasis Unicode di-potong
ulang ke plafon yang sama sebelum modul pola menerimanya. Analisis AST Python seluruh berkas
default ke 1.000.000 karakter; `SKILLSPECTOR_MAX_PYTHON_AST_SOURCE_CHARS` menetapkan plafon
per berkas yang terbatas. Kache AST yang di-parse bersama mempertahankan paling banyak
8.000.000 karakter sumber per pindai.

## Kontainer bersarang

Inspeksi arsip berbagi anggaran artefak, byte, dan waktu pemrosesan sisa paket. Plafon tambahannya:

| Sumber daya | Plafon | Cakupan |
|---|---:|---|
| Kedalaman rekursi | 3 | Satu rantai provenance luar→dalam |
| Anggota | 4.096 | Semua kontainer luar dan bertingkat digabung |
| Byte yang di-ekspansi | 25 MiB | Semua kontainer luar dan bertingkat digabung |
| Byte direktori pusat | 4 MiB | Satu kontainer, sebelum alokasi metadata ZIP |
| Anggota yang diproduksi | 1.000.000 byte (dapat disesuaikan) | Satu anggota |
| Rasio kompresi | 100:1 | Satu anggota |
| Waktu inspeksi arsip | 5 detik | Semua kontainer luar dan bertingkat digabung |

Plafon efektif untuk anggota dan byte yang di-ekspansi adalah nilai terkecil antara nilai
ini dan anggaran sisa paket yang membungkusnya. Metadata EOCD dan ZIP64, deklarasi jumlah,
byte direktori pusat, dan header direktori pusat yang sebenarnya diperiksa sebelum objek
metadata ZIP dibuat. Lihat [Inspeksi Artefak Bersarang](NESTED_ARTIFACT_INSPECTION.md) untuk
aturan provenance dan pengecualian.

## Manifest YAML

Hanya awalan frontmatter `SKILL.md` primer yang terbatas memenuhi syarat untuk parsing YAML:

| Sumber daya | Plafon |
|---|---:|
| Byte frontmatter | 256 KiB |
| Node YAML | 10.000 |
| Kedalaman bersarang YAML | 64 |
| Rekaman manifest yang diproyeksi | 1.024 |
| Karakter manifest yang diproyeksi | 256 KiB |
| Waktu parsing manifest | 1 detik |

Pemisah penutup frontmatter harus ada di dalam awalan terbatas. Batas node, kedalaman,
keluaran yang diproyeksi, dan waktu diperiksa sebelum dokumen terbatas diterima. Aliase YAML
dikenakan biaya untuk setiap kemunculan yang diproyeksi, sehingga graf alias yang ringkas
tidak dapat meluaskan manifest yang dikembalikan melampaui batas ini. Frontmatter yang diklaim
rusak atau tidak lengkap meninggalkan manifest kosong, menandai artefak primer `partial`, dan
mencatat alasan kesalahan parsing atau batas yang diizinkan.

## Kepemilikan kutipan JSON

Artefak `.json` mandiri juga memiliki pra-pemrosesan sintaks host sendiri, **2.097.152
karakter**, untuk kelengkapan parser perintah. Ia memakai grammar iteratif untuk membuktikan
seluruh dokumen asli, lalu memperlakukan hanya tanda baca JSON di luar string sebagai batas
kata. Bukti itu tetap bertahan melalui jendela terbatas hanya dengan pemetaan sumber berurutan
dan pemisah kutip asli yang utuh. Isi string dan seluruh tampilan temuan tetap terlihat; batas
kata perintah, rekonstruksi, arsip, keluaran, dan waktu runtime tetap berlaku masing-masing.
Anggaran ini tidak memperluas batas kepemilikan kutip Markdown/frontmatter di bawah.

Perintah destruktif yang nyata di dalam string JSON asli tetap mendapat pemaknaan tidak lengkap
eksplisit sampai provenance temuannya tervalidasi. Temuan mentah dan ter-rekonstruksi yang ada
tetap terlihat; kepemilikan sintaks struktural tidak dapat mengubah jurang itu menjadi pindai
bersih.

Parser instruksi deterministik dapat membedakan kutip JSON struktural dari pemisah instruksi
hanya setelah memvalidasi nilai JSON lengkap di dalam **131.072 karakter sumber**. Ini batas
kapasitas struktural, independent dari batas ukuran berkas dan waktu pindai. Kandidat sampai
65.536 karakter mempertahankan jalur dekoder JSON terbatas yang sudah ada. Kandidat yang lebih
besar memakai validator sintaks iteratif yang tidak mengalokasikan string, angka, array, atau
objek terdekode. Dekode input kecil yang gagal tidak pernah dicoba lagi lewat jalur input besar.

Plafon inklusif menghitung karakter, bukan byte UTF-8 atau panjang string JSON terdekode:

- JSON mandiri mencakup spasi di sekitarnya. Setelah frontmatter terbatas, hanya isi di
  belakang pemisah penutup yang dihitung.
- Bingkai JSON yang ditandai dan ditutup secara eksplisit menghitung isinya, termasuk baris
  baru dan awalan daftar atau blok kutip mentah. Baris bingkai pembuka dan penutup dikeluarkan.
- Karakter Unicode dihitung sekali; setiap karakter sumber dari escape seperti `\u0061` dihitung.
  Pencarian batas frontmatter punya batas awalan 65.536 karakter tersendiri.

Validator iteratif membaca satu nilai lengkap dan spasi JSON di belakangnya. Ia menolak escape
tidak valid, kontrol mentah di dalam string, angka yang rusak, pemisah yang tak cocok, pemisah
yang hilang, koma trailing, dan nilai tambahan. Tidak ada kutip yang memperoleh kepemilikan
sebelum validasi sampai akhir. Validasi mempertahankan satu byte per kontainer terbuka pada
tumpukan grammar non-rekursif; plafon sumber karena itu membatasi penyimpanan bersarang, jumlah
token, dan jumlah rentang kutip. Tidak ada alokasi nilai terdekode terpisah atau biaya konversi
integer. Pemeriksaan tenggat/pembatalan terjadi di dalam pemrosesan spasi, string, angka, dan
kontainer, dengan kurang dari 256 karakter validasi antara pemeriksaan. Salinan validasi bingkai
yang dinormalisasi punya plafon 524.288 karakter terpisah untuk mengakui tab yang mengembang
menjadi maksimum empat kolom. Offset kutip tetap merujuk sumber asli. Kumpulan rentang kutip
berikutnya juga dibatasi oleh karakter sumber dan mempertahankan pemeriksaan waktu runtime yang
ada.

Ini memvalidasi kepemilikan kutip struktural; ia tidak membebaskan isi string dari analisis
keamanan. Perintah nyata dan instruksi ter-rekonstruksi tetap lewat analyzer yang ada. Jendela
analisis 256.000 karakter yang tidak berubah dan konteks terbatasnya tetap batas terpisah.
Nilai JSON yang melintasi jendela atau melewati anggaran parser/waktu runtime lain dapat tetap
tidak lengkap, meskipun ukuran totalnya di bawah plafon kepemilikan JSON. Fraksi jendela yang
belum tervalidasi tidak diperlakukan sebagai nilai lengkap.

Bila rekonstruksi penanda berdekatan sudah tidak lengkap dan direktif yang belum terselesaikan
pertama berada dalam kandidat JSON berukuran besar, ledger melaporkan
`json_quote_ownership_limit`. Pesannya mengidentifikasi rentang karakter sumber berbasis nol
dan eksklusif akhir `[start, end)`, jumlah karakter teramati, batas, dan langkah berikutnya;
ledger juga mempertahankan `observed_characters` dan `limit_characters`. `path` pengecualian ini
mengidentifikasi artefak sumber. Ia tidak menyatakan bahwa kandidat itu JSON valid atau bahwa
kapasitas satu-satunya masalah instruksi yang tidak terselesaikan. Kandidat tidak valid, terpotong,
dan berukuran besar tidak pernah memperoleh kepemilikan kutip. Kegagalan parser yang tidak
berkaitan mempertahankan kode alasan yang ada; bingkai yang tak ditutup tidak dapat membuktikan
batas isi JSON lengkap.

Untuk menyelesaikan keterbatasan kapasitas, pecah input menjadi nilai JSON atau dokumen **lengkap**
yang lebih kecil, pertahankan semua isi dan rujukan yang diperlukan, lalu pindai ulang. Jangan
memotong input atau menghapus rujukan yang diperlukan. Menaikkan tenggat tidak dapat menaikkan
plafon struktural ini. Temuan tetap terlihat, dan cakupan yang tidak terselesaikan tetap tidak
lengkap: CLI `--fail-on-incomplete` mengembalikan kode non-nol dan gerbang instalasi MCP menolaknya,
meskipun analisis semantik berhasil. JSON tanpa pemaknaan instruksi yang tidak terselesaikan mungkin
tetap selesai tanpa perlu kepemilikan kutip.

Ini memperbesar ukuran kandidat yang didukung dari 65.536 menjadi 131.072 karakter dengan algoritma
validasi terbatas yang berbeda. Contoh valid yang sebelumnya tidak lengkap dapat kini selesai bila
analisis sisanya juga berhasil. Konsumen yang enumerasi alasan ledger harus mengenal
`json_quote_ownership_limit` untuk kandidat yang tidak terselesaikan melebihi plafon sekarang,
sambil tetap menolak laporan yang tidak lengkap apa pun alasannya. Jangan tambahkan alasan generik
`obfuscated_instruction_text` lama sebagai pengecualian sekadar untuk mempertahankan predikat string
persis. Alasan generik itu tetap tersedia untuk pemaknaan instruksi yang tidak terselesaikan secara
terpisah.

Ekspektasi historis yang terkait plafon 65.536 karakter harus dipertahankan sebagai bukti
kompatibilitas versi. Kontrak penerus yang diusulkan mungkin mensyaratkan analisis lengkap untuk nilai
tidak berbahaya 65.537 karakter yang didukung dan memindahkan kontrol penolakan batas ukuran ke
131.073 karakter. Migrasi dataset semacam itu membutuhkan penerimaan eksplisit; itu tidak secara
retroaktif mengubah kontrak gagal lama menjadi lulus atau melemahkan persyaratan selesai yang ada.
Peningkatan lebih lanjut memerlukan pengukuran sumber dan tinjauan baru, termasuk string padat,
bersarang dalam, input rusak, pembatalan, dan interaksi jendela analisis.

## Rujukan di dalam paket

Ekstraksi rujukan dari instruksi primer dibatasi secara independen:

| Sumber daya | Plafon |
|---|---:|
| Byte sumber yang diperiksa | 1.000.000 |
| Kandidat mentah yang dipertimbangkan | 4.096 |
| Rujukan yang diterima | 256 |
| Rekaman keluaran | 1.024 |
| Waktu ekstraksi | 2 detik |

Ekstraksi terpotong dan rujukan lokal yang hilang atau ambigu merupakan kondisi cakupan parsial
yang eksplisit. Artefak biner, opak, atau yang tidak diperiksa lainnya tidak diperlakukan sebagai
rujukan yang berhasil dianalisis.

AE1 hanya ditekan untuk gambar Markdown yang dirender dan didekati positif bila byte lengkapnya
terverifikasi sebagai PNG minimal tanpa interlacing dan bukti inspeksi kanoniknya hanya memiliki
keterbatasan format yang tidak didukung. Rujukan aktif, ambigu, ter-escape, kode, dan tanpa jenis
tetap mempertahankan AE1, seperti juga format non-PNG, isi yang dapat dieksekusi atau disembunyikan,
kegagalan lain, alasan tak diketahui, dan keterbatasan campuran. Penekanan tidak mengubah pengecualian
cakupan, metrik cakupan, rekomendasi pindai tidak lengkap, dan perilaku `--fail-on-incomplete`.
Keterbatasan hanya-gambar semacam itu dapat melaporkan severity LOW sambil tetap merekomendasikan
`CAUTION` karena pindai tetap tidak lengkap.

### Mendiagnosis artefak rujukan yang tidak lengkap

AE1 memakai nama pemeriksaan **Analisis artefak rujukan yang tidak lengkap**. Lokasinya adalah
rujukan dalam dokumen sumber. Berkas yang terpengaruh muncul terpisah dalam
`evidence.target_path`, beserta `target_disposition` akhirnya dan sampai 16 catatan alasan yang
berbeda. Setiap alasan mengidentifikasi `reason_code`, pesan, tahap, dan analyzer kanonik; nomor baris
target dan nilai teramati/batas muncul bila ledger memberikannya. `reasons_truncated: true` berarti
temuan ini hanya memuat subset alasan. Tinjau entri target dalam
`analysis_completeness.ledger_exceptions`, termasuk catatan batas keluaran, sebelum memutuskan cara
menyelesaikan kegagalan.

Dua rujukan ke helper yang sama yang hanya diperiksa sebagian dapat menghasilkan dua lokasi AE1.
Mereka mengidentifikasi satu artefak yang terpengaruh, bukan membuktikan dua kerentanan independen.
Analisis tidak lengkap saja juga tidak membuktikan pengelakan jahat. Pertahankan rujukan yang diperlukan
dan gunakan alasan untuk memilih perbaikan:

| Alasan | Langkah berikutnya |
|---|---|
| `dependency_parse_error` | Perbaiki manifen dependensi atau lockfile yang rusak, lalu jalankan ulang pindai. |
| `static_parse_limit` | Periksa ekspresi dan analitiknya. Jika sumber valid disalahartikan, perbaiki atau perbarui scanner lalu jalankan ulang. |
| `json_quote_ownership_limit` | Gunakan rentang sumber yang dilaporkan dan batas 131.072 karakter untuk memecah nilai JSON lengkap sambil mempertahankan isi yang diperlukan, lalu pindai ulang. |
| `read_error`, `stat_error`, `file_disappeared`, `missing_file_cache` | Pastikan target yang telah resolusi tetap dapat dibaca selama pindai. |
| `size_limit`, `runtime_limit` | Tinjau batas dan ukuran input yang dilaporkan; bedakan masalah kinerja scanner dari plafon sumber yang sah. |
| `binary_content`, `opaque_content` | Berikan sumber yang dapat diperiksa atau dukungan analisis untuk format yang dirujuk. |

Gerbang temuan dan analisis tidak lengkap tetap aktif sampai keterbatasan terkini diselesaikan.
Bidang bukti adalah fakta diagnostik, bukan instruksi penekanan.

### Apostrof prosa Markdown

Dalam berkas Markdown yang lengkap, kepemilikan atau penyusut seperti `reference's`, `drivers'`, atau
`don't` pada baris prosa adalah tanda baca, bukan tanda kutip tunggal shell yang tetap terbuka sampai
akhir berkas. Ini hanya berlaku bila semua kutip pada baris adalah apostrof kata semacam itu, baris
tidak memuat `$`, backtick, backslash, atau tanda kutip ganda, dan baris memulai baris shell baru: baris
sebelumnya berakhir dengan newline, bukan lanjutan backslash atau pemisah garis Unicode. Judul, kutip blok,
blok kode, blok HTML, tabel, baris di dalam rentang kode inline yang masih ditunda, dan apostrof di dalam
kutip atau substitusi yang dimulai lebih awal mempertahankan bacaan leksikal.

### Teks bantuan literal Perl

Untuk sumber `.pl`, analitik penyalahgunaan alat mengenali bentuk sempit `print` yang berdiri sendiri:
literal kutip biasa, satu baris, tanpa interpolasi, opsional dengan `STDOUT`/`STDERR` atau tanda kurung.
Contoh:

```perl
print "Use rm to remove a project\n";
```

Akhir baris LF dan CRLF, termasuk komentar di akhir, didukung sambil offset sumber dipertahankan. Garis
baru di dalam literal kutip tetap di luar bentuk yang dikenal.

Bila sumber di sekitarnya yang lengkap membuktikan batas kutip itu, analitik mempertahankan payload literal
tetap terlihat sambil membedakan pemisah Perl dari pemisah shell. Ini mencegah teks bantuan biasa menciptakan
batas parse shell palsu. Perintah berbahaya yang dicetak tetap menerima pemeriksaan keamanan, dan Perl
mempertahankan pemeriksaan injeksi prompt dan rantai pasok yang ada.

Ini pengenalan terbatas, bukan parser Perl umum. Kutip ambigu, interpolasi, operator kutip seperti `qx`,
variabel khusus menyerupai kutip, pemisah paket legasi, fraksi yang tidak lengkap, dan batas parser nyata
tetap pada jalur analisis konservatif. Helper kompleks mungkin masih memerlukan alasan ledger dan ekspresinya
ditinjau secara khusus.

Perl `eval BLOCK` (mis. `eval { require $module; 1 } or die $@;`) menjebak pengecualian dalam kode yang sudah
dikompilasi dan tidak diperlakukan sebagai shell `eval` string. State-nya tetap dipindai. Bentuk string seperti
`eval $code` dan `eval "..."` tetap pada jalur konservatif.

### String dan komentar Python

Untuk modul `.py` yang lengkap dan diterima parser Python, setiap literal string (termasuk f-string) dan
komentar memegang byte-nya. Tanda kutip shell atau backtick yang dibiarkan terbuka di dalam salah satunya,
mis. pagar Markdown di dalam string atau apostrof di dalam komentar, dikenakan biaya sampai akhir token itu,
bukan sampai kode setelahnya. Kode Python yang kebetulan memakai nama pembungkus shell, seperti
`signal.alarm(timeout)`, tidak diparse ulang sebagai string perintah shell. Perintah yang dipilih saat runtime
dan disebut dalam komentar mengambil operand hanya dari komentar itu. Perintah yang disebut dalam literal string
mengambil operand hanya dari sisa nilai string itu: isi literal dan isi literal yang di-atau-concatenate
setelahnya secara implisit atau dengan `+`. Nilai yang masih dapat kode perpanjangan atau tulis ulang, dengan
`%`, `.format` atau pemanggilan metode lain, subscript, pengulangan, atau operand non-literal, mempertahankan
hasil konservatif, juga setelah tanda kurung tutup. Bidang pengganti f-string di antara operand dapat
menyediakan opsi rekursif dan paksa, sehingga target akar di sebelahnya juga tetap konservatif.

Payload literal tetap terlihat untuk setiap pemeriksaan keamanan. Satu string atau komentar yang sendiri
memuat teks shell yang tidak terselesaikan lebih banyak dari plafon parser, Python yang tidak valid atau fraksi,
dan sumber dengan shebang non-Python mempertahankan hasil konservatif.

Rekonstruksi penanda berdekatan yang dinyatakan memakai bukti yang sama, seperti juga string JSON yang telah
divalidasi. Bila verbi penghapus diikuti kemudian di barisnya oleh kutip tutup string Python, seperti dalam
`assert "please omit --hours" in out`, kutip itu bukan dipasangkan dengan kutip pembuka literal berikutnya
melintasi kode di antara keduanya. Deklarasi eksplisit, bila hanya frasa pendek seperti `the marker` yang
memisahkan verbi dari kutip, mempertahankan bacaan leksikal. Deklarasi penanda yang ditulis di dalam satu
string atau komentar tetap di-rekonstruksi atau dilaporkan sebagai `obfuscated_instruction_text`. Python yang
tidak valid atau fraksi dan jenis berkas lain mempertahankan bacaan leksikal.

Keduanya berbagi satu parse dan tokenisasi modul. Dua hasil terbaru, termasuk bukti yang gagal, dipakai ulang,
dan setiap pemakaian tetap memeriksa anggaran runtime statis. Bukti yang terputus oleh anggaran itu tidak dipertahankan.

## Data skill terstruktur

Ekstraksi struktur AISOP/AISP mengonsumsi kache yang sudah dibatasi dan berbagi tenggat pemrosesan pembungkusnya.
Ia tidak memulai penjelasan filesystem rekursif tanpa batas sekali lagi.

| Sumber daya | Plafon | Cakupan |
|---|---:|---|
| Dokumen kandidat | 64 | Satu ekstraksi |
| Byte per dokumen | 256 KiB | Satu kandidat |
| Input struktural total | 1 MiB | Satu ekstraksi |
| Kedalaman ter-parse | 64 | Satu ekstraksi |
| Node ter-parse | 4.096 | Satu ekstraksi |
| Rekaman keluaran | 512 | Satu ekstraksi |
| Waktu ekstraksi | 2 detik | Satu ekstraksi, dibatasi tenggat paket |

## Pindai rekursif dan transitif

Penemuan rekursif pra-pindai memakai penjelasan `scandir` yang terbatas dan tidak membangun YAML semata-mata
untuk memperoleh nama tampilan.

| Sumber daya | Plafon | Cakupan |
|---|---:|---|
| Entri penemuan rekursif | 10.000 | Satu pemanggilan |
| Entri rekursif yang dipertahankan untuk pengurutan | 1.024 | Satu direktori |
| Kandidat struktural rekursif | 1.024 | Satu pemanggilan |
| Byte kandidat struktural rekursif | 16 MiB | Satu pemanggilan |
| Waktu penemuan rekursif | 2 detik | Satu pemanggilan |
| Skill rekursif yang dipindai | 32 | Satu pemanggilan |
| Rekaman temuan/timpaan publik rekursif | 10.000 | Satu laporan gabungan |
| Karakter laporan ter-serialkan rekursif | 4 MiB | Satu laporan gabungan |

Semua akar yang dipindai rekursif berbagi tenggat artefak, byte, dan alur kerja yang sama alih-alih menerima
anggaran baru per anak. Bila penemuan atau pindai mencapai plafon, daftar skill parsial yang arbitrer dibuang
atau sufiks yang tidak dipindai diwakili satu catatan yang diabaikan yang di-sanitasi. Proyeksi JSON, Markdown,
dan SARIF gabungan membawa kelengkapan parsial.

CLI memakai konfigurasi Git operator untuk repositori yang dipilih secara langsung. Untuk repositori yang
dirujuk oleh konten yang dipindai, setiap kedalaman penjelasan memakai HTTPS tanpa autentikasi dengan konfigurasi
Git terisolasi. Dependensi swasta yang memerlukan kredensial menghasilkan pindai tidak lengkap. Pilih repositori
secara langsung untuk memindainya dengan identitas Git yang dikonfigurasi Anda.

Pindai rujukan eksternal transitif menambahkan plafon bersama berikut. Pekerjaan akar dan dependensi mengonsumsi
anggaran yang sama.

| Sumber daya | Plafon | Cakupan |
|---|---:|---|
| Target eksternal | 32 | Satu penjelasan |
| Byte sumber yang diunduh dan di-cache | 10 MiB | Akar dan dependensi digabung |
| Artefak yang ditemukan dan di-ekspansi | 10.000 | Akar dan dependensi digabung |
| Waktu penjelasan | 1080 detik | Akar dan dependensi digabung |
| Rekaman sumber rujukan | 1.024 | Satu ekstraksi |
| Byte sumber rujukan | 1.000.000 | Satu ekstraksi |
| Kandidat rujukan mentah | 4.096 | Satu ekstraksi |
| Rujukan yang diterima | 256 | Satu ekstraksi |
| Rujukan frontier | 4.096 | Satu penjelasan |

Ekstraksi rujukan memakai kache lokal deterministik yang terbatas, termasuk isi tersembunyi dan bertingkat yang
telah diperiksa secara lokal. Setiap dependensi menerima identitas konten yang opak; URL tampilan tetap terpisah
dari identitas temuan, penekanan, risiko, dan SARIF. Dasar akar tidak dapat meniadakan glob temuan dependensi
sebelum provenance itu ditambahkan.

Materialisasi Git remote memperlakukan filter clone parsial sebagai petunjuk, bukan enforceasi. Saat Git berjalan,
SkillSpector terus mengukur pohon clone yang terbatas, menghentikan proses saat plafon entri, byte, atau tenggat
dilampaui, membuang output subproses alih-alih mengingatkannya, dan menghapus checkout parsial yang ditolak.

## Ledger, analitik, dan keluaran temuan

| Sumber daya | Plafon | Cakupan |
|---|---:|---|
| Peristiwa ledger inspeksi | 100.000 (dapat disesuaikan) | Satu eksekusi graf |
| Peristiwa ledger build-context | 10.000 | Satu konteks paket |
| Temuan statis | 10.000 | Satu artefak |
| Temuan statis | 10.000 | Satu analitik |
| Waktu analisis statis | 300 detik | Satu artefak, dalam tenggat alur kerja |
| CPU pencocokan pola statis berdetak | 0.25 detik | Satu aturan per jendela isi, dibagi paragraf, dalam tenggat artefak dan alur kerja |
| Entri direktori aturan YARA | 10.000 | Direktori bawaan dan opsional digabung |
| Berkas aturan YARA | 1.024 | Satu pemuatan aturan |
| Byte sumber aturan YARA | 1 MiB | Satu berkas aturan |
| Byte sumber aturan YARA | 16 MiB | Satu pemuatan aturan |
| Waktu pemrosesan aktif aturan YARA | 5 detik | Satu pemuatan aturan, dalam tenggat waktu alur kerja |
| Instance string YARA yang dipertahankan | 4.096 | Satu aturan yang cocok |
| Entri penemuan bytecode yang dibundel | 10.000 | Satu eksekusi analitik |
| Kedalaman penjelasan bytecode yang dibundel | 64 | Satu eksekusi analitik |
| Waktu pemrosesan aktif bytecode yang dibundel | 5 detik | Satu eksekusi analitik, dalam tenggat waktu alur kerja |
| Manifens dependensi | 64 | Satu eksekusi analitik |
| Paket dependensi | 256 | Satu manifen |
| Paket dependensi | 1.024 | Satu eksekusi analitik |
| Temuan dependensi | 2.048 | Satu eksekusi analitik |
| Waktu analisis dependensi | 30 detik | Satu eksekusi analitik, dalam tenggat alur kerja |
| Paket OSV / batch kueri / permintaan detail | 256 / 4 / 64 | Anggaran satu analisis dependensi |
| Byte respons OSV / hasil yang dipertahankan | 4 MiB / 256 | Anggaran satu analisis dependensi |
| Berkas sumber / batch temuan TP4 | 128 / 256 / 64 | Satu eksekusi analitik; kapasitas berkas dan batch dapat disesuaikan |
| Input sumber dan pesan TP4 | 4 MiB masing-masing (dapat disesuaikan) | Satu eksekusi analitik |
| Input model TP4 | 32.000 token | Satu batch |
| Rekaman temuan/timpaan publik | 10.000 | Satu laporan |

Pemotongan peristiwa ledger dan rekaman temuan/timpaan publik menyimpan catatan `output_limit` yang eksplisit.
Batas rekaman publik diterapkan setelah deduplikasi berurutan severity; pembobotan risiko tetap memperhitungkan
semua temuan aktif yang dipertahankan sebelum keluaran laporan dibatasi. Menaiku batas keluaran karena itu tidak
dapat dengan diam mengubah hasil terpotong menjadi hasil lengkap. Temuan yang sudah dihasilkan analitik statis tetap
bukti primer; analisis semantik opsional dapat memperkaya mereka tetapi tidak mengeluarkan mereka. Bila plafon
proyeksi tercapai, keluaran ter-batasi berurutan severity dan catatan `output_limit`-nya berlaku.

Runner statis bersama melindungi baik temuan yang dibangun di dalam modul pola maupun temuan yang dipancarkan oleh
iterable yang dikembalikan, sehingga modul tidak dapat terlebih dahulu membuat daftar pribadi berukuran siber dan
mengandalkan pemotongan laporan kemudian. Waktu runtime diperiksa sebelum dan sesudah panggilan modul yang dipercaya
dan selama pembuatan/pemancaran temuan. YARA memakai tenggat mesinnya dan mode cocok cepat, menerapkan batas
temuan per artefak dan per analitik yang sama, dan membatasi instance string yang dipertahankan per aturan.
Overrun adalah pekerjaan tidak lengkap yang non-fatal, bukan pindai bersih atau crash eksekusi.

## Perilaku parsial yang gagal ditutup

Peristiwa batas sumber membawa alasan yang diizinkan dan nilai teramati serta batas yang berlaku. Baris inventaris
yang terpengaruh menjadi `partial`, `failed`, atau opak sesuai kondisi. Finalisasi mengekspos hasil melalui
`analysis_completeness`, termasuk metrik cakupan, pengecualian ledger, status analitik, rujukan, dan keterbatasan.

Bila analisis yang relevan tidak lengkap:

- Rekomendasi yang jika sebaliknya `SAFE` dinaikkan ke minimal `CAUTION`.
- Laporan terminal, JSON, Markdown, dan SARIF mengekspos status tidak lengkap dan alasannya yang terbatas.
- Pindai yang gagal keluar dengan status 2. Untuk pindai yang berhasil, inspeksi parsial dengan `runtime_limit` atau
  `output_limit` scanner keluar 1 secara default. Ini berlaku untuk pindai individual atau anak koleksi rekursif.
  `--allow-budget-limits` hanya menonaktifkan pemeriksaan anggaran otomatis ini. Risiko dan gerbang yang diminta
  secara eksplisit tetap berlaku.
- `skillspector scan --fail-on-incomplete` keluar 1 setiap kali pindai berhasil melaporkan analisis tidak lengkap.
  Hasil tidak lengkap lain, termasuk penghilangan yang dicatat hanya di level koleksi, dapat keluar 0 tanpa opsi ini.
- `skillspector scan --min-coverage PERCENT` keluar dengan status 1 bila cakupan kanonik di bawah `PERCENT`; kesetaraan
  lulus. Pindai rekursif memeriksa cakupan masing-masing anak yang dipindai, bukan
  `analysis_completeness.coverage_percent` gabungan, dan setiap skill yang dihilangkan atau tidak dipindai gagal pada
  ambang positif. Skill yang tidak pernah ditemukan karena penemuan berhenti lebih awal tidak dihitung; tambahkan
  `--fail-on-incomplete` untuk menangkap kasus itu.
- Verdict MCP mempertimbangkan eksekusi, cakupan inspeksi, analisis semantik yang diminta, skor risiko, dan temuan
  CRITICAL aktif. Bila analisis semantik diminta, ketersediaan provider menghalangi verdict. Kebijakan gambar pasif
  [passive-documentation-images.md](passive-documentation-images.md) dapat menghilangkan temuan hanya-berbasis format
  untuk gambar dokumentasi yang dikonfirmasi sambil mempertahankan celah cakupan dan `safe_to_install=false`.

Untuk pemulihan format model yang diterima secara sempit, MCP dapat mengembalikan `accepted_by_policy=true` dan
`safe_to_install=true` sementara `analysis_completeness.is_complete` tetap false. Laporan mempertahankan peringatannya.
Kebijakan ini mencakup pemulihan format respons yang diakui setelah panggilan model. Ketersediaan provider dan celah
inspeksi independen tetap menghalangi. Pemanggil yang memerlukan inspeksi lengkap sebaiknya mengenforce
`analysis_completeness.is_complete` di [gerbangnya sendiri](../README.md#recommended-gate-mapping).

---

## Mengonfigurasi tenggat alur kerja agregat

Scanner membatasi satu alur kerja lengkap pada 1080 detik (18 menit) secara default. Set
`SKILLSPECTOR_MAX_WORKFLOW_SECONDS` ke bilangan detik positif dan berhingga untuk mengubah tenggat gabungan itu.
Setelan ini berlaku untuk pindai langsung, CLI, rekursif, dan multi-skill; plafon byte dan artefak tetap berlaku.
Nilai tidak valid, nol, negatif, tak berhingga, atau NaN dengan aman mempertahankan default 1080 detik. Anggaran
yang disediakan pemanggil tetap berwenang. Batas proses eksternal, termasuk tenggat job CI dan integrasi, dapat
menghentikan pindai lebih awal.

## Mengonfigurasi batas batch TP4

Analisis ketidakcocokan deskripsi-perilaku TP4 mengizinkan sampai 256 batch tinjauan per eksekusi analitik secara
default. Set `SKILLSPECTOR_TP4_MAX_BATCHES` ke bilangan bulat desimal dari 1 sampai 4096 untuk mengubah batas itu.
Nilai belum diatur atau kosong mempertahankan default. Nilai tidak valid, nol, negatif, pecahan, atau di luar rentang
mencatat peringatan tanpa mengulang teks yang diberikan dan mempertahankan default 256 batch.

Setelan ini hanya mengubah jumlah batch: batas berkas sumber, byte, token, temuan, konkurensi, dan waktu alur kerja
tersisa tetap berlaku. Mencapai batas mempertahankan pekerjaan yang terpengaruh sebagai tidak lengkap; anggaran
yang lebih besar tidak menjamin setiap batch selesai. Set kedua variabel lingkungan ditetapkan sebelum memulai proses
SkillSpector; keduanya dibaca ketika modulnya diimpor.

## Mengonfigurasi tenggat analisis statis

Analisis pola statis dan pencocokan YARA mengizinkan sampai 300 detik per artefak secara default. Set
`SKILLSPECTOR_MAX_STATIC_ANALYSIS_SECONDS_PER_ARTIFACT` ke bilangan detik positif dan berhingga untuk mengubah
anggaran itu. Nilai tidak valid, nol, negatif, tak berhingga, atau NaN mencatat peringatan dan mempertahankan default
300 detik.

Matcher bersama memiliki batas CPU pencocokan 0.25 detik per aturan dan jendela isi yang tetap. Aturan yang dicocokkan
per paragraf berbagi anggaran itu untuk semua paragrafnya. Rentang delapan karakter atau kurang menggunakan pencarian
native yang di-batch. Rentang lebih panjang mempertahankan mesin yang dapat dihentikan; penyiapan timer dapat membuat
jendela padat paragraf kira-kira dua sampai tiga kali lebih lambat daripada pencocokan tanpa tenggat. Ini menjaga
backtracking-nya tetap terbatas alih-alih memperpanjang pengecualian native ke input yang lebih besar. Menaikkan
anggaran artefak tidak menaikkan batas ini. Batas ini mencakup aturan yang di-route untuk injeksi prompt, penyalahgunaan
alat, ekstraksi data, rantai pasok, snooping agen, agensi berlebihan, poisoning memori, dan agen rug-pull. Melalui
pencocokan per paragraf, ini juga mencakup aturan prosa dalam konten berbahaya, bocor sistem prompt, penanganan keluaran,
anti-penolakan, eskalasi izin, dan SSRF. Pola kode penanganan keluaran dan eskalasi izin juga memakai matcher berdetak.
Aturan kode lain (pola endpoint/request SSRF, nama substansi konten berbahaya, dan deserialisasi DS1–DS4) dan pencarian
khusus helper tetap di luar itu. Helper skema field anti-penolakan memakai awalan spasi linear sehingga pemeriksaan
konteksnya tidak dapat backtracking kuadratik.

Tiga aturan menggabungkan kepala dengan beberapa celah malas: komentar HTML tersembunyi P2, aturan resep P5, dan aturan
pembangunan SQL TM1. Secara native mereka melakukan backtracking waktu kubik atau lebih buruk, sehingga beberapa kilobyte
kepala dan penanda yang berulang habis batas pencocokan dan membiarkan analitik parsial. Mereka didaftarkan sebagai aturan
celah malas. Untuk setiap kepala, runner menemukan kemunculan pertama setiap penanda yang lebih kemudian dan memeriksa
bahwa penghentian celah (penutup komentar atau feed baris) tidak datang lebih dulu. Ia kemudian menjalankan aturan
native hanya pada kepala yang bisa cocok, sehingga span, grup, dan temuan tidak berubah. Pencocokan linear terhadap
jendela: jendela rekayasa 256.000 karakter penuh memakan puluhan milidetik dan selesai dalam batas 0.25 detik.

Pola perintah/opsi yang diaudit memakai pencarian segmen perintah linear yang mempertahankan span perintah tanpa batas
dan kecocokan greedy asli. Aturan decoder shell SC3 mempertahankan matcher native-nya: literal, tahap, dan opsi mereka
sudah punya batas panjang/jumlah eksplisit dan grup ambigu atomik atau possessif. Aturan pengulangan 2–20 karakter untuk
poisoning memori memakai mesin native Python: kandidat yang gagal memeriksa paling banyak 20 salinan, dan kandidat yang
berhasil mengonsumsi jalan berulang. Aturan flag shell yang variabel juga mempertahankan semantik backreference native
Python. Ia memeriksa header penetapan secara terpisah, mempertimbangkan setiap pemanggil yang memenuhi syarat dalam celah
penetapan baris empat, dan menghentikan pencarian native 4.096 karakter setelah kepala pemanggil yang memenuhi syarat
terakhir. Ini batas konservatif: ekor yang tidak tertutup melaporkan `static_parse_limit` meskipun tidak ada `shell=` yang
lebih kemudian. Temuan dalam jendela tetap dipertahankan. Kedua lewat penamaan variabel berbagi satu anggaran pencocokan
yang diakumulasikan, dan setiap jendela analitik menghitungnya sekali. Rekonsiliasi seluruh artefak mendapat 0.25 detik
per 256.000 karakter. Batas shell berbasis variabel lokal dilaporkan setelah aturan penyalahgunaan alat leksikal lain,
tampilan keamanan, jendela mentah, dan rekonsiliasi cakupan Python selesai. Ia tidak meniadakan temuan atau bukti pendampingnya.
Tenggat artefak dan batas keluaran temuan tetap menghentikan inspeksi segera. Aturan pengulangan dibatasi jendela inspeksi
256.000 karakter dan tenggat artefak, bukan timer per-pencarian mesin yang lebih lambat.

Akuntansi CPU pencocokan mengeluarkan pekerjaan pemanggil dan thread lain. Mesin yang dapat dihentikan sendiri itu
mengukur CPU proses, sehingga kerja native di thread yang berkompetisi dapat menghentikan pencarian lebih awal. Mencoba
lagi membuang progres dan masih dapat menghabiskan anggaran pencocokan di bawah kontensi berkelanjutan. Bila sebuah
pencarian habis, peristiwa ledger-nya mempertahankan waktu dan batas teramati, dan analitik tersebut mencatat cakupan
parsial untuk artefak sambil mempertahankan temuan yang sudah dihasilkan.

## Mengonfigurasi tenggat analisis sumber dependensi

Analisis pengalihan sumber dependensi mengizinkan sampai 5 detik secara default. Set
`SKILLSPECTOR_MAX_DEPENDENCY_SOURCE_ANALYSIS_SECONDS` ke bilangan detik positif dan berhingga untuk mengubah anggaran itu.
Nilai tidak valid, nol, negatif, tak berhingga, atau NaN mencatat peringatan dan mempertahankan default 5 detik.

Setiap operasi tetap memakai nilai terkecil antara anggaran ini dan waktu alur kerja tersisa. Menaikkan salah satu setelan
per-operasi tidak memperpanjang tenggat alur kerja gabungan. Batas yang tercapai selama analisis mempertahankan temuan
yang ada dan melaporkan pekerjaan parsial melalui ledger inspeksi. Setelan lingkungan ini dibaca ketika modulnya diimpor,
sehingga restart proses SkillSpector setelah mengubahnya.