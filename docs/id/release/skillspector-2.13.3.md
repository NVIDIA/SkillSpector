# SkillSpector 2.13.3

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.3.md)


Rilis patch ini berdasar pada rilis pemeliharaan v2.13.2 yang sudah terbit, mempertahankan perbaikannya dan versi Python yang didukung, sekaligus menambahkan perbaikan keamanan P0 dan integritas pindai yang digabung terpilih, termasuk empat pembaruan keamanan dependensi.

## Perbaikan

- [#945](https://github.com/NVIDIA/SkillSpector/pull/945): Menjadikan batas batch perbandingan deskripsi alat dapat dikonfigurasi dengan `SKILLSPECTOR_TP4_MAX_BATCHES`, default **256**, dan menaikkan batas waktu alur kerja default menjadi **1.080 detik (18 menit)**, yang dikonfigurasi dengan `SKILLSPECTOR_MAX_WORKFLOW_SECONDS`. Batas file, byte, token, konkurensi, dan penyedia lainnya tetap ditegakkan. Rilis ini juga mencakup perubahan eksekusi batch paralel terbatas yang diperlukan dari commit upstream [`9919c159`](https://github.com/NVIDIA/SkillSpector/commit/9919c159597e62016214a1d97ae1eb559e547b11), yang menghormati `SKILLSPECTOR_MAX_LLM_CONCURRENCY` dan mempertahankan urutan hasil batch.
- [#946](https://github.com/NVIDIA/SkillSpector/pull/946): Memvalidasi apakah respons AI benar-benar selesai dan mengandung bidang yang diperlukan. Melaporkan penolakan, respons terpotong, bidang yang hilang, dan hasil alat yang tidak valid sebagai inspeksi tidak lengkap. Memperbolehkan pemulihan pemformatan terbatas hanya bila respons yang selesai mempertahankan nilai dan struktur yang sama. Gunakan konfigurasi respons terstruktur yang konsisten di seluruh analyzer, termasuk rute gateway Opus 5 yang didukung, dan jalankan penemuan semantik melalui jalur asinkron bersama.
- [#948](https://github.com/NVIDIA/SkillSpector/pull/948): Mengenali sintaksis shell yang terbatas tambahan, kepemilikan string Python, dan teks template browser yang dihasilkan tanpa memperlakukan data biasa sebagai perintah shell yang tak selesai. Mempertahankan temuan dan inspeksi tidak lengkap ketika teks dapat mencapai eksekusi perintah, sintaksis ambigu, atau batas analisis terlampaui.

## Keamanan dan integritas pindai

- [#924](https://github.com/NVIDIA/SkillSpector/pull/924) dan [#938](https://github.com/NVIDIA/SkillSpector/pull/938): Menolak tujuan laporan rekursif dan basis yang akan menimpa input utama atau input skill anak yang ditemukan, termasuk alias file.
- [#919](https://github.com/NVIDIA/SkillSpector/pull/919): Melaporkan inspeksi tidak lengkap ketika direktori aturan YARA khusus yang diminta tidak tersedia.
- [#772](https://github.com/NVIDIA/SkillSpector/pull/772): Memasukkan temuan gap-fill non-Bahasa Inggris ke skor, rekomendasi, dan status keluar pemindai batch yang disumbangkan, bukan mempertahankan verdict SAFE yang usang.
- [#906](https://github.com/NVIDIA/SkillSpector/pull/906): Memeriksa skrip Python tanpa ekstensi dengan shebang CRLF sambil merekam ketidakpastian interpreter.
- [#874](https://github.com/NVIDIA/SkillSpector/pull/874): Memulihkan cakupan PowerShell untuk pengkodean SC3 dan pemeriksaan instruksi tersembunyi P2.
- [#882](https://github.com/NVIDIA/SkillSpector/pull/882): Mempertahankan batas garis shell di antara pagar kode Markdown saat rekonstruksi penanda, mencegah garis perintah terpisah digabung menjadi direktif yang menyesatkan. Rangka backtick yang ditolak dan panjang dipindai secara linear di dalam batas teks yang berlaku.
- [#826](https://github.com/NVIDIA/SkillSpector/pull/826): Mengikuti pembacaan kredensial yang bersarang di header permintaan `urllib` ke perangkap jaringan.
- [#776](https://github.com/NVIDIA/SkillSpector/pull/776) dan [#881](https://github.com/NVIDIA/SkillSpector/pull/881): Memeriksa perintah `npx` di konfigurasi MCP JSON dan mengenali nama file kredensial/konfigurasi Claude, Cline, dan Roo Code tambahan. [#683](https://github.com/NVIDIA/SkillSpector/pull/683) yang diperlukan hanya menerima pin versi pada operand paket yang relevan, sehingga pin lebih lanjut pada paket lain tidak dapat menyembunyikan paket yang tidak dipbenarkan. Temuan perintah JSON mempertahankan baris sumber yang benar bila kunci memakai escape atau muncul lebih dari sekali.
- [#893](https://github.com/NVIDIA/SkillSpector/pull/893): Mendeteksi penulisan ke file dan direktori memori agen yang dikenal dari pembawa tes yang dijalankan otomatis, termasuk jalur Windows mentah yang didukung. Koreksi tinjauan rilis mencegah tujuan yang tidak terminasi menyebabkan backtracking regex yang berlebihan.
- [#860](https://github.com/NVIDIA/SkillSpector/pull/860): Menambahkan sinyal YARA berkeyakinan lebih rendah dan terbatas untuk berjalan direktori, enkripsi, dan penulisan biner lintas garis. Aturan ransomware yang lebih kuat yang ada dipertahankan; tanda tangan baru tidak membuktikan file mana yang diganti oleh sebuah penulisan.
- [#765](https://github.com/NVIDIA/SkillSpector/pull/765): Mengekstrak dependensi Pipenv dan memeriksa versi terkunci, mempertahankan inspeksi tidak lengkap untuk deklarasi dependensi yang malformasi atau tidak didukung.
- [#915](https://github.com/NVIDIA/SkillSpector/pull/915): Memperbarui pin lockfile yang terkena advisory menjadi `anyio 4.14.2`, `certifi 2026.10.19`, `langgraph-sdk 0.4.4`, dan `urllib3 2.8.0`, tanpa memperluas rentang Python yang didukung.
- [#949](https://github.com/NVIDIA/SkillSpector/pull/949): Menampung batas waktu matcher integritas artefak sehingga artefak berikutnya tetap diperiksa dan pekerjaan yang batas waktunya habis tetap secara eksplisit tidak lengkap.

## Cakupan dan peningkatan

Batas yang dinaikkan memungkinkan pindai yang lebih besar; kelengkapan tetap bergantung pada ukuran input, latensi penyedia, dan batas analisis yang tersisa. Pembungkus Pi dan OpenCode di rilis pemeliharaan ini mempertahankan timeout proses 120 detik; gunakan CLI langsung untuk pindai yang membutuhkan batas waktu alur yang lebih panjang.

Perubahan ini tidak menyediakan analisis umum untuk perintah yang dihasilkan dan dimuat selama eksekusi, termasuk helper dan arsip yang dihasilkan. Alur seperti itu mungkin masih melaporkan inspeksi tidak lengkap. Pemulihan pemformatan tidak menciptakan konten yang hilang atau mengubah respons AI yang belum selesai menjadi tinjauan yang selesai.

Regenerasi dan tinjau basis temuan yang terikat versi untuk 2.13.3, bukan memberi label ulang basis dari versi scanner lain. Rilis GitHub menyediakan wheel dan distribusi sumber; alur publikasi tidak mempublikasikan ke PyPI.
