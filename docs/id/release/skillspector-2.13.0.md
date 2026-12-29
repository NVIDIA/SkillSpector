# SkillSpector v2.13.0

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.0.md)


## Ringkasan

Rilis ini mem-backport selektif pengawasan keamanan, perbaikan pindai yang memblokir, dan dukungan Python eksekusi ke v2.12.0. Rilis ini memuat 55 PR terpilih; #743 termasuk melalui #734. Rilis ini tidak memuat setiap perubahan yang digabung ke `main` sejak v2.12.0.

## Catatan kompatibilitas

- Default NVIDIA Build beralih ke GLM-5.3 setelah default lama dipensiunkan. Overriding model eksplisit tetap didukung.
- Provider analisis Codex CLI dinonaktifkan karena sandbox read-only-nya mengizinkan akses ke rahasia host. Gunakan provider lain yang didukung.
- Listener MCP HTTP dibatasi ke loopback. Deployment terjauh memerlukan proxy yang mengautentikasi.
- Pembuatan basis menggunakan penggantian atomik. Pembaruan yang tidak dapat menjaga pemilik atau kelompok secara aman ditolak; tulis file basis baru.
- Bila direktori riil yang berakhir dengan `!` bertabrakan dengan path anggota arsip, ganti nama direktori tersebut agar kedua file dapat diperiksa sepenuhnya.
- Basis dengan sidik jari eksak terikat versi dan harus diregenerasi setelah meng-upgrade.
- Pindai statis saja tidak memerlukan provider LLM aktif. Pindai yang mengaktifkan LLM tetap menolak setelan provider yang tidak dikenali.
- Default penyedia lainnya tetap seperti di v2.12.0. Perubahan default model baru dari #806 dan rollback-nya di #824 tidak diikutkan.

## Perubahan yang disertakan

### Keamanan dan integritas pindai

- [#471](https://github.com/NVIDIA/SkillSpector/pull/471): Membaca metadata SKILL.md dengan benar bila file diawali penanda encoding tak terlihat.
- [#473](https://github.com/NVIDIA/SkillSpector/pull/473): Mendeteksi karakter kontrol arah teks yang dapat menyamarkan kode di skrip terbundel, bukan hanya Markdown.
- [#499](https://github.com/NVIDIA/SkillSpector/pull/499): Menandai cakupan pindai rekursif sebagai tidak lengkap ketika folder skill terhubung secara sengaja dilewati.
- [#545](https://github.com/NVIDIA/SkillSpector/pull/545): Mendeteksi akses ke file sensitif bahkan bila path-nya dirakit dari string tetap.
- [#557](https://github.com/NVIDIA/SkillSpector/pull/557): Menandai analisis tidak lengkap ketika aturan YARA khusus tidak dapat dimuat atau dikompilasi.
- [#577](https://github.com/NVIDIA/SkillSpector/pull/577): Mempertahankan temuan perintah shell berbahaya ketika analisis Python yang lebih dalam tidak dapat menggantikannya dengan pasti.
- [#578](https://github.com/NVIDIA/SkillSpector/pull/578): Menjaga temuan perintah shell yang berbeda tetap terpisah, meski potongan tampilannya identik.
- [#593](https://github.com/NVIDIA/SkillSpector/pull/593): Menambahkan peringatan keyakinan lebih rendah untuk skrip multiline yang tampak membuka shell jarak jauh, sambil mempertahankan deteksi satu baris yang ada.
- [#595](https://github.com/NVIDIA/SkillSpector/pull/595): Menampilkan berapa folder skill terhubung yang dilewati dan menyertakan hitungan itu pada cakupan pindai rekursif.
- [#601](https://github.com/NVIDIA/SkillSpector/pull/601): Memeriksa file deklarasi TypeScript yang lengkap sebelum memperlakukannya sebagai non-eksekusi, sehingga kode runtime yang sebagian atau disamarkan tidak dilewati.
- [#604](https://github.com/NVIDIA/SkillSpector/pull/604): Menandai pengaturan terbundel yang menjalankan perintah, mengalihkan lalu lintas AI, atau menyetujui otomatis server tool terhubung.
- [#611](https://github.com/NVIDIA/SkillSpector/pull/611): Menemukan alur Python dari pembacaan rahasia ke penggunaan berisiko meski penetapan dan penggunaannya tampak pada kedalaman penyarangan berbeda.
- [#632](https://github.com/NVIDIA/SkillSpector/pull/632): Memeriksa hook yang dideklarasikan di manifes plugin Claude dan melaporkan cakupan tidak lengkap bila deklarasi tersebut tidak dapat diperiksa sepenuhnya.
- [#637](https://github.com/NVIDIA/SkillSpector/pull/637): Membuat basis tersimpan mencakup setiap kemunculan temuan yang diulang, sehingga pindai berikutnya menonaktifkannya konsisten.
- [#655](https://github.com/NVIDIA/SkillSpector/pull/655): Mendeteksi pengaturan Node terbundel yang memakai flag pendek `-r` untuk memuat dan menjalankan kode tambahan.
- [#657](https://github.com/NVIDIA/SkillSpector/pull/657): Mempertahankan temuan eksak pada basis dan melindungi file basis yang ada selama regenerasi.
- [#691](https://github.com/NVIDIA/SkillSpector/pull/691): Meningkatkan respons TP4 untuk rute Opus 5 spesifik provider OpenAI dan menolak hasil alat yang hilang, malformasi, atau bertentangan.
- [#702](https://github.com/NVIDIA/SkillSpector/pull/702): Menempelkan keputusan tinjauan AI pada temuan yang benar dan membedakan ketidaksepakatan dari tinjauan yang hilang atau gagal.
- [#721](https://github.com/NVIDIA/SkillSpector/pull/721): Mendeteksi data sensitif yang diteruskan ke permintaan opener `urllib`, termasuk pemanggilan opener inline.
- [#725](https://github.com/NVIDIA/SkillSpector/pull/725): Menampilkan nama, nama file, dan temuan yang tidak terpercaya secara harfiah di laporan terminal, mencegah krisis markup dan penipuan.
- [#729](https://github.com/NVIDIA/SkillSpector/pull/729): Menolak output pindai yang menunjuk ke file input, termasuk tautan simbolik atau hard link, mencegah penulisan yang tidak sengaja.
- [#733](https://github.com/NVIDIA/SkillSpector/pull/733): Menolak nama dan temuan yang tidak terpercaya memasukkan judul, baris, atau HTML palsu ke laporan Markdown batch.
- [#734](https://github.com/NVIDIA/SkillSpector/pull/734): Menampilkan nama skill dan error yang tidak terpercaya secara harfiah di terminal batch sehingga markup dan karakter kontrol tidak dapat menipu keluaran.
- [#735](https://github.com/NVIDIA/SkillSpector/pull/735): Menolak teks temuan dan nama file yang tidak terpercaya mengubah struktur laporan Markdown, memakai perlindungan bersama untuk laporan inti dan batch.
- [#736](https://github.com/NVIDIA/SkillSpector/pull/736): Menghentikan pindai MCP remote dari menggunakan kredensial Git server untuk mengklon repositori pribadi sambil mempertahankan akses Git lokal yang terpercaya.
- [#737](https://github.com/NVIDIA/SkillSpector/pull/737): Menonaktifkan provider analisis Codex CLI karena sandbox read-only-nya masih memungkinkan bacaan rahasia host, mengarahkan pengguna ke provider lain.
- [#738](https://github.com/NVIDIA/SkillSpector/pull/738): Membatasi variabel lingkungan yang diteruskan ke provider CLI agen sehingga variabel rahasia yang tak terduga tidak diteruskan ke proses anak.
- [#739](https://github.com/NVIDIA/SkillSpector/pull/739): Menolak keluaran pemindai yang panjang menghalangi redaksi rahasia Pi sambil tetap menyembunyikan rahasia sebelum keluaran tampilan dipendekkan.
- [#740](https://github.com/NVIDIA/SkillSpector/pull/740): Menolak literal Python yang dirancang dan kepala fungsi yang belum selesai dari menyebabkan pindai yang sangat lambat.
- [#743](https://github.com/NVIDIA/SkillSpector/pull/743): Menerapkan timeout batch per skill dengan menghentikan pekerja yang macet sementara pindai lain tetap berjalan.
- [#744](https://github.com/NVIDIA/SkillSpector/pull/744): Membatasi akses MCP HTTP tanpa autentikasi ke mesin lokal; akses terjauh memerlukan proxy yang mengautentikasi.
- [#745](https://github.com/NVIDIA/SkillSpector/pull/745): Menyembunyikan rahasia pendek yang dikonfigurasi dari keluaran OpenCode tanpa merusak nilai JSON; file laporan yang ditulis terpisah di luar redaksi ini.
- [#746](https://github.com/NVIDIA/SkillSpector/pull/746): Menetapkan tindakan checkout alur kerja rilis ke commit tetap sehingga tag versi yang bergerak tidak dapat diam-diam mengubah kode yang dijalankannya.
- [#758](https://github.com/NVIDIA/SkillSpector/pull/758): Menolak laporan registry menimpa file inputnya.
- [#767](https://github.com/NVIDIA/SkillSpector/pull/767): Menjaga token GitHub rilis keluar dari konfigurasi Git selama pemasangan dependensi dan build.
- [#786](https://github.com/NVIDIA/SkillSpector/pull/786): Mendeteksi muatan shell ter-encode yang didekode dan dieksekusi.
- [#791](https://github.com/NVIDIA/SkillSpector/pull/791): Menuntut persetujuan untuk input pindai Pi eksternal dan memblokir include YARA yang membaca file.
- [#792](https://github.com/NVIDIA/SkillSpector/pull/792): Memisahkan cache konten lokal dan yang dirujuk sehingga penekanan basis tidak dapat menggunakan file yang salah.
- [#793](https://github.com/NVIDIA/SkillSpector/pull/793): Menolak path disk riil ditimpa oleh anggota arsip dengan path virtual sama. Tabrakan mempertahankan konten riil dan melaporkan cakupan gagal.
- [#794](https://github.com/NVIDIA/SkillSpector/pull/794): Memeriksa instruksi yang terbaca yang disembunyikan di belakang prefix file biner sambil menjaga aset PDF/GIF biasa dan metadata XMP tidak memicu alarm palsu. Binari yang dirujuk atau dieksekusi tetap melaporkan batas inspeksinya.
- [#795](https://github.com/NVIDIA/SkillSpector/pull/795): Menganggap bundel tanda tangan OMS sebagai input tak terpercaya, memeriksa metadata terdekode, dan mempertahankan bukti riil serta cakupan tidak lengkap bila pemaknaan gagal.
- [#796](https://github.com/NVIDIA/SkillSpector/pull/796): Melaporkan respons LLM yang malformasi sebagai analisis tidak lengkap, bukan hasil kosong yang berhasil.

### Perbaikan pemblokiran dan regresi

- [#623](https://github.com/NVIDIA/SkillSpector/pull/623): Mempertahankan temuan Python ketika kolom lokasi parser hilang, tanpa crash atau menggabungkan temuan yang berbeda.
- [#627](https://github.com/NVIDIA/SkillSpector/pull/627): Mengenali lebih banyak kalimat dan daftar Markdown biasa sehingga tanda kutipnya tidak memicu peringatan parsing shell dan pindai tidak lengkap yang salah.
- [#634](https://github.com/NVIDIA/SkillSpector/pull/634): Memparsing penetapan shell yang dikutip dengan benar sehingga teks pelengkap yang tidak berbahaya tidak membuat pindai tampak tidak lengkap secara salah.
- [#661](https://github.com/NVIDIA/SkillSpector/pull/661): Menghindari peringatan keparahan tinggi yang menyesatkan pada referensi diri SKILL.md sambil tetap melaporkan file yang hilang atau ambigu.
- [#686](https://github.com/NVIDIA/SkillSpector/pull/686): Menerima default variabel shell biasa dan nilai penetapan tanpa menandai file-nya sebagai sebagian diperiksa secara salah.
- [#700](https://github.com/NVIDIA/SkillSpector/pull/700): Menurunkan peringatan untuk pipeline unduh sederhana yang terbukti mem-parsing data yang masuk daripada mengeksekusinya.
- [#704](https://github.com/NVIDIA/SkillSpector/pull/704): Mengenali escape `printf` shell yang aman ter-encode tanpa menandai analisis tidak lengkap secara salah.
- [#748](https://github.com/NVIDIA/SkillSpector/pull/748): Mengalihkan default NVIDIA Build dari GLM-5.2 yang sudah dipensiunkan ke GLM-5.3 sambil mempertahankan overriding model eksplisit.
- [#799](https://github.com/NVIDIA/SkillSpector/pull/799): Melacak alur data sensitif berdasarkan cakupan fungsi, menghindari tabrakan antara nama variabel yang tidak berhubungan.
- [#802](https://github.com/NVIDIA/SkillSpector/pull/802): Menjaga file yang dikecualikan secara sengaja terpisah dari pekerjaan analyzer yang gagal di laporan cakupan.

- [#828](https://github.com/NVIDIA/SkillSpector/pull/828): Menghitung waktu CPU sendiri dari langkah bytecode menuju batas pemrosesannya, sehingga menunggu di balik analyzer yang berjalan bersama tidak membuat pindai bersih tidak lengkap. Batas waktu pindai keseluruhan tetap berlaku.
- [#844](https://github.com/NVIDIA/SkillSpector/pull/844): Menghindari peringatan eksekusi untuk pipeline decode-to-checksum sambil mempertahankan peringatan untuk muatan yang dieksekusi atau diredireksi. Menjaga lokasi kesalahan disk dan arsip terpisah bila path bertabrakan.

### Dukungan Python eksekusi

- [#579](https://github.com/NVIDIA/SkillSpector/pull/579): Mengenali lebih banyak file Python yang dieksekusi, termasuk file `.pyw` dan peluncur tanpa ekstensi.

## Catatan integrasi

Perubahan terpilih diterapkan sebagai delta merge terhadap v2.12.0. Penanganan respons bersama yang diperlukan, dukungan analyzer, dan helper mode statis yang netral provider diadaptasi tanpa mengimpor fitur yang ditunda. PR rilis mencatat adaptasi dan hasil validasi yang persis.

Tinjauan rilis juga mengidentifikasi backtracking berlebihan dalam pengenalan deklarasi TypeScript. Pencocokan kini memiliki batas waktu; file yang tidak dapat dibuktikan inert di dalamnya tetap layak untuk analisis eksekusi.

## Validasi

[PR rilis](https://github.com/NVIDIA/SkillSpector/pull/833) mencatat commit yang diuji, identitas wheel, hasil uji distribusi sumber dan wheel terpasang, contoh pindai, pemeriksaan NVIDIA Build live, dan celah tinjauan yang tersisa. Setiap hasil diberi cakupan sesuai revisi yang diuji.

## Keterbatasan yang diketahui

- Batas yang ada pada analisis, input yang tidak didukung, dan penyedia yang diminta yang tidak tersedia tetap terlihat sebagai cakupan tidak lengkap. Proses yang selesai bukan bukti skill bersih.
- Penyuntingan rahasia pendek berlaku untuk respons ekstensi OpenCode; file laporan yang ditulis terpisah di luar redaksi tersebut.
- Rilis terpilih ini tidak memuat perbaikan dari PR yang terbuka. Respons penyedia yang malformasi dilaporkan sebagai analisis tidak lengkap; rilis ini tidak mengklaim memperbaiki provider eksternal yang mengembalikan respons yang tidak valid.
