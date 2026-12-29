# Dasar / Penekanan Kesalahan Positif

Analyzer SkillSpector — terutama yang semantik berbasis LLM — dapat menghasilkan
temuan yang benar secara umum tetapi tidak dapat ditindaklanjuti untuk skill
*Anda* (pola kerangka/arsitektur, konvensi alat pihak pertama, praktik laboratorium
yang diterima). **Dasar (baseline)** memungkinkan Anda menahan (menonaktifkan)
temuan temu yang diketahui sehingga:

- skor risiko hanya mencerminkan **masalah yang belum ditinjau**,
- pindai ulang hanya menampilkan temuan **baru** (CI/CD bertahap), dan
- setiap penekanan membawa **alasan** yang dapat diaudit.

Temuan yang ditekan tidak pernah memengaruhi skor risiko atau jumlah temuan aktif.
Mereka tetap ada di SARIF dengan penanda penekanan eksternal untuk keterlibatan
audit. Mereka hanya ditampilkan di laporan terminal/Markdown bila Anda memakai
`--show-suppressed`, dan selalu tercantum (dapat dibaca mesin) di laporan JSON
di bawah `suppressed` / `suppressed_count`.

> Menjawab [issue #88](https://github.com/NVIDIA/SkillSpector/issues/88).

## Mulai Cepat

```bash
# 1. Terima semua temuan terkini sebagai dasar (jalankan sekali).
skillspector baseline ./my-skill/ -o .skillspector-baseline.yaml

# 2. Komit dasar, lalu pindai terhadapnya. Hanya temuan BARU yang dilaporkan.
skillspector scan ./my-skill/ --baseline .skillspector-baseline.yaml

# Tinjau apa yang ditekan.
skillspector scan ./my-skill/ --baseline .skillspector-baseline.yaml --show-suppressed
```

Bila pindai memakai aturan YARA tambahan, sediakan direktori yang sama saat
menghasilkan dan menerapkan dasar:

```bash
skillspector baseline ./my-skill/ --no-llm --yara-rules-dir ./team-rules/ -o baseline.yaml
skillspector scan ./my-skill/ --no-llm --yara-rules-dir ./team-rules/ --baseline baseline.yaml
```

Aturan kustom dimuat bersama aturan bawaan dengan include dinonaktifkan. Direktori
aturan yang hilang atau tidak valid mempertahankan perilaku analisis tidak lengkap
yang ada pada pindai; pindai yang gagal tidak dapat menghasilkan dasar. Perubahan
bukti sumber atau temuan aturan dapat membatalkan sidik jari (fingerprint) eksak,
sehingga tinjau temuan baru sebelum menghasilkan ulang.


## CLI

| Perintah / opsi | Deskripsi |
|------------------|-------------|
| `skillspector baseline <path> [-o FILE] [--no-llm] [--yara-rules-dir PATH] [--reason TEXT]` | Memindai dan menulis dasar yang menekan fingerprint setiap temuan terkini. Keluaran default: `.skillspector-baseline.yaml`. |
| `skillspector scan <path> --baseline FILE` (`-b`) | Menekan temuan yang cocok dengan dasar sebelum pembobotan/laporan. |
| `skillspector scan <path> --baseline FILE --show-suppressed` | Juga menampilkan temuan yang ditekan (tetapi tidak memengaruhi skor). |
| `skillspector scan <direktori-atau-zip-lokal> --use-shipped-baseline` | Menerapkan `.skillspector-baseline.yaml` kanonik di akar skill setelah meninjau penekanan penulis. `--baseline` eksplisit lebih didahulukan. |

Untuk ZIP lokal, penemuan memakai akar skill yang diekstrak dengan aman, termasuk
satu direktori pembungkus. Tanpa opt-in, dasar arsip tidak dimuat. Dasar yang
malformed dan di-opt-in akan gagal pada pindai. Opsi ini hanya berlaku untuk akar
yang diminta, bukan dasar yang diberikan oleh rujukan transposisi, dan tidak
mengaktifkan penemuan dasar terpilih untuk URL jarak jauh.

File dasar yang hilang, malformed, atau tidak didukung keluar dengan kode 2.
Pembuatan juga keluar dengan kode 2 tanpa membuat atau menggantikan keluaran ketika
pembuatan gagal, termasuk analisis semantik yang gagal atau konten utama yang tidak
dapat dibaca. Perbaiki kegagalan dan jalankan ulang pindai sebelum menerima temuannya.
Gunakan `--no-llm` bila Anda memang hanya ingin menerima temuan statis.

Pindai yang berhasil tetapi tidak lengkap dapat menghasilkan dasar untuk temuan
yang teramati, dengan peringatan di stderr. Ini tidak menerima konten yang tidak
diperiksa atau menutup celah cakupan: laporan berikutnya tetap menyatakan status
tidak lengkap dan rekomendasi meskipun semua temuan teramati ditekan.

Bila dasar yang dipilih atau keluaran dasar disimpan di dalam target pindai,
SkillSpector memperlakukan file persis itu sebagai pengecualian cakupan eksplisit.
Ini mencegah teks aturan yang sensitif menciptakan temuan terhadap dirinya sendiri
atau masuk ke sidik jari yang dihasilkan ulang. File dasar lain dan file YAML/JSON
saudara tetap dalam cakupan pindai normal kecuali dipilih dengan `--baseline` atau
`-o`.

Gunakan `skillspector baseline ./my-skill/ -o -` untuk mengeluarkan JSON ke stdout.
Ini tersedia juga di Windows. Arahkan ke **file baru di luar target pindai**,
lalu gantikan dasar yang ada hanya setelah perintah keluar dengan kode 0.
Mengarahkan langsung ke atas file lama memotongnya sebelum pindai dimulai, bahkan
ketika pindai gagal. Di Windows PowerShell 5.1, gunakan `cmd /c` untuk pengarahan
atau `Out-File -Encoding utf8`; encoding default `>` adalah UTF-16LE yang tidak
diterima pemuat dasar. Periksa `$LASTEXITCODE` sebelum menggantikan dasar lama.
Keluaran berkas memerlukan operasi direktori POSIX tanpa follow dan gagal sebelum
analisis bila tidak didukung. Dasar baru memakai mode 0600; dasar yang ada
mempertahankan metadata akses saat diganti dengan aman. Pembaruan yang menulis
in-place ditolak. Induk harus dapat ditulis; induk symlink dan file non-regular
ditolak; macOS juga memerlukan direktori induk yang dapat dibaca.

## Format File Dasar

YAML atau JSON (ekstensi `.json` memilih keluaran JSON saat menghasilkan). Dua
mekanisme saling melengkapi:

```yaml
version: 2
scanner_version: "X.Y.Z" # dihasilkan otomatis; jangan diedit

rules:                       # ditulis manusia, berbasis glob, tahan perubahan
  - id: "SQP-1"              # glob atas id aturan temuan
    reason: "Pita frasa pemicu adalah sifat deskripsi, bukan kerentanan"
  - id: "SSD-2"
    path: "example-skill/SKILL.md"       # glob atas jalur temuan
    message: "*example false-positive phrase*"   # glob atas deskripsinya atau teks yang cocok
    reason: "False positive: frasa pemicu tidak berbahaya, bukan instruksi"

fingerprints:                # dihasilkan mesin, persis
  - hash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    rule_id: "SDI-2"         # informasi (untuk pembaca manusia file ini)
    file: "example-skill/SKILL.md"
    reason: "Diterima — membaca lingkungan sendiri untuk konteks"
```

### `rules` — penekanan glob

Temuan ditekan bila **semua** bidang yang ditetapkan sebuah aturan cocok dengannya;
bidang yang tidak ditetapkan cocok dengan apa pun. Gunakan ini untuk:

- **Penekanan pola global** — `id: "SQP-1"` (atau `id: "SQP-*"`) meniadakan suatu
  aturan atau keluarga aturan di semua skill.
- **Penekanan berdasarkan skill/file** — tambahkan `path:` (dan bila perlu
  `message:`) untuk membatasi penekanan pada skill, berkas, atau pesan tertentu.

Referensi bidang:

| Bidang | Dicocokkan dengan | Catatan |
|-------|-----------------|-------|
| `id` (atau `rule_id`) | `Finding.rule_id` | glob |
| `path` (atau `file`) | `Finding.file` | glob; `*` melintasi `/`, `**` sinonim untuk `*` |
| `message` | `Finding.message`, plus teks yang dicocokkan yang ditampilkan sebagai `finding` di laporan | glob, tidak peka huruf besar/kecil; bungkus kata kunci dengan `*` untuk subteks |
| `detector_message` (versi 3) | hanya `Finding.message` | glob tidak peka huruf besar/kecil atas pesan analyzer |
| `reason` | — | wajib; dicatat di laporan dan audit |

Untuk aturan yang hanya detektor, set `version: 3` dan gunakan `detector_message`
bersama id aturan dan jalur yang diinginkan. Versi 3 mempertahankan perilaku
`message` yang ada. Bila kedua bidang diset, keduanya harus cocok. Scanner versi
lama menolak versi 3, sehingga mereka tidak dapat diam-diam mengabaikan pemilih
yang lebih sempit. Aturan versi 1 dan 2 yang ada mempertahankan perilakunya.
Gunakan sidik jari di bawah untuk menerima bukti persis.

Pencocokan glob memakai [`fnmatch`](https://docs.python.org/3/library/fnmatch.html)
Python, sehingga `*` melintasi pemisah jalur (`*SKILL.md` cocok dengan `a/b/SKILL.md`).
Aturan **tahan perubahan (drift-tolerant)**: tetap berfungsi setelah nomor baris
bergeser atau isi diubah kata.

### `fingerprints` — penekanan persis

Setiap entri adalah digest SHA-256 penuh atas JSON kanonik yang mengikat temuan
ke versi SkillSpector, jalur komponen yang dinormalkan, teks lengkap yang terdekode
yang disajikan ke scanner, dan semua bidang risiko/bukti (termasuk aturan, severity,
confidence, lokasi, teks yang cocok, konteks, niat, dan tag). Dihasilkan oleh
`skillspector baseline`, ini secara sengaja persis: mengubah sumber atau naikkan
versi SkillSpector mempertahankan temuan aktif hingga ditinjau dan dasar dihasilkan
ulang.

Analisis LLM dan meta-analisis dapat mengubah penjelasan, remediasi, confidence, atau
bukti lain antara pindai berkas yang tak berubah. Hasil itu tetap aktif bila sidik
jari persisnya berbeda. Untuk penerimaan statis yang dapat diulang, gunakan
`--no-llm` untuk pembuatan dasar dan pindai berikutnya.

Pembuatan menghitung sidik jari setiap temuan asli sebelum kompaksi laporan, termasuk
cocok berulang pada baris berbeda dan cocok identik di berkas berbeda. Hanya sidik
jari persis yang identik berbagi satu entri. Dasar yang dihasilkan versi yang
terdampak dapat menghilangkan kemunculan ini; hasilkan ulang untuk memasukkannya.
Bila dasar lengkap melebihi batas ukuran atau rekaman pemuat, pembuatan gagal
sebelum menggantikan file keluaran alih-alih menulis dasar sebagian. Setelah
validasi, pembuatan menulis file sementara lengkap di samping tujuan lalu
menggantikan keluaran secara atomik. Tulis atau penggantian yang gagal mempertahankan
dasar yang ada. Tujuan yang ada harus berupa file reguler yang dapat ditulis; symlink
dan file khusus ditolak. Penggantian memerlukan direktori induk yang dapat ditulis.
Di POSIX, file baru hanya memberi akses pemiliknya; bit izin dan kepemilikan file
biasa yang ada dipertahankan, termasuk akses grup. ACL akses disalin melalui deskripsi
tervalidasi sebelum isi apa pun ditulis. Pembaruan non-pemilik, atau pembaruan yang
tidak dapat mempertahankan grup tujuan, gagal tanpa mengubah dasar yang ada.
Gunakan file keluaran baru yang dikelola pemilik atau `--output -` yang diarahkan ke
file baru dalam kasus tersebut. Jangan diarahkan ke atas dasar bersama: itu
menulis ulang inode in place dan dapat mengubah berkas lain yang berjaringan keras
(hard link). Pembuatan tidak berbalik ke penulisan in-place, yang akan kehilangan
jaminan penggantian atomik dan keamanan hard-link. Semua operasi jalur memakai deskripsi
induk yang sama tanpa follow sehingga pertukaran direktori tidak dapat mengalihkan
tulisan.

Setiap entri v2 wajib berupa pemetaan dengan hash `sha256:` 64-heks karakter dan
`reason` tidak kosong. `rule_id` dan `file` adalah bidang informasi untuk pemeriksa.
Bila isi sumber tidak tersedia atau `scanner_version` tidak cocok, sidik jari
persis gagal ditutup (fail closed) dan menahan tidak ada yang ditekan. Gunakan
`rules` hanya bila Anda memang ingin penekanan yang telah ditinjau bertahan dari
perubahan isi sumber.

### Migrasi dasar versi 1

Sidik jari versi 1 mengabaikan bukti yang cocok dan isi sumber, sehingga temuan
tidak berbahaya dan berbahaya dapat berbagi sidik jari bila aturan, berkas, baris,
dan pesan generik tidak berubah. Mereka tidak dapat dinaikkan dengan aman tanpa
pindai baru dan tinjauan manusia. SkillSpector menolak file versi 1 yang memuat
sidik jari; jalankan ulang `skillspector baseline`, tinjau ulang setiap entri yang
dihasilkan, dan komit file v2. File legasi yang hanya berisi aturan eksplisit tetap
dimuat dengan peringatan agar penekanan kebijakan yang ditinjau dipertahankan.
Jangan menyalin hash lama ke file baru.

Pindai rekursif multi-skill menolak `--baseline` dan `--use-shipped-baseline` bersama
dengan kode keluar 2. Sidik jari persis dibatasi pada masing-masing skill yang
dipindai secara independen, dan pindai rekursif multi-skill tidak menerapkan dasar
terpilih per anak. Pindai setiap sub-skill secara terpisah dengan `--baseline` atau
`--use-shipped-baseline`-nya sendiri. Pindai single-skill tetap mendukung `--recursive`
bersama salah satu opsi tersebut.

## Bagian Ini dalam Alur

Penekanan diterapkan di **node laporan** (`skillspector/nodes/report.py`), tempat
tunggal di mana temuan dipbobotan dan diformat, sehingga CLI dan API REST apa pun
di masa depan berperilaku identik. CLI memuat file dasar ke
`skillspector.suppression.Baseline` dan meneruskannya lewat state graf
(`state["baseline"]`, `state["show_suppressed"]`); node laporan memisahkan temuan
menjadi dipertahankan vs ditekan melalui
`skillspector.suppression.partition_findings`.

## Alur Kerja yang Diusulkan

1. Tinjau pindai pertama dan hasilkan sidik jari v2 persis untuk temuan yang
   diterima secara individual. Simpan `rules` yang tahan perubahan untuk penekanan
   kebijakan yang disengaja dan sangat terbatas: perubahan sumber tidak membatalkannya,
   sehingga aturan luas dapat menyembunyikan isi jahat yang baru.
2. Komit file dasar ke repositori.
3. Di CI, jalankan `skillspector scan <path> --baseline <file>`; build gagal
   (kode 1) hanya bila temuan **baru** mendorong skor risiko di atas ambang.
4. Tinjau secara periodik dengan `--show-suppressed` dan bersihkan entri yang usang.