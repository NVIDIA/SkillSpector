# Pemeriksaan Artefak Bersarang

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../NESTED_ARTIFACT_INSPECTION.md)

SkillSpector membuat inventaris berkas reguler yang tersembunyi dan memeriksa konten kompatibel ZIP secara lokal. Kontainer dikenali dari bytes dan struktur internalnya, bukan ekstensi berkasnya. Kontainer dokumen yang didukung adalah DOCX, XLSX, dan PPTX; anggota ZIP generik dan anggota kompatibel ZIP bersarang menggunakan kebijakan penelusuran yang sama.

Tautan ke kontainer yang berhasil diperiksa tidak membuat kemasan biner menjadi artefak yang tidak diperiksa. Cakupan mempertahankan hasil setiap anggota: kegagalan baca arsip, batas sumber daya, anggota yang hilang, atau kegagalan analisis nanti masih mencegah pemeriksaan lengkap. Anggota opak yang tidak diperiksa dihitung dalam cakupan dan menjaga arsip yang mengapit tetap parsial, termasuk ketika skill tidak menautkan ke arsip. Gambar yang tidak sengaja dapat dikecualikan ketika bytes lengkapnya lulus pemeriksaan PNG, JPEG, atau BMP pasif yang didukung. Referensi langsung dan berkas eksekusi yang tidak diperiksa mempertahankan hasil cakupan mereka sendiri.

Anggota bersarang menggunakan jalur virtual stabil yang mempertahankan provenansi lengkapnya:

```text
outer-file!/nested.zip!/scripts/setup.sh
```

## Lokasi komponen JSON

Baris komponen JSON melestarikan jalur virtual ini dalam `path`, mencocokkan lokasi finding dan entri ledger pemeriksaan. Anggota arsip juga mengekspos provenansi inventaris yang ada:

```json
{
  "path": "bundle.whl!/package/module.py",
  "type": "python",
  "executable": true,
  "outer_path": "bundle.whl",
  "nested_path": "package/module.py",
  "container_type": "zip",
  "container_ancestry": ["zip"],
  "container_depth": 1
}
```

`outer_path` menyebut kontainer fisik relatif terhadap root sumber komponen tersebut. `nested_path` mempertahankan rantai anggota penuh di dalamnya, termasuk batas `!/` bersarang. Setiap anggota mempertahankan baris komponen, tanda eksekusi, tipe, jumlah baris, dan ukuran byte miliknya. Berkas biasa tidak memperoleh bidang arsip hanya karena namanya mengandung `!/`.

Konsumen harus membedakan anggota virtual dari berkas di disk: `executable: true` menjelaskan konten anggota, bukan keberadaan jalur virtualnya di disk. Gunakan identitas sumber dan `path` lengkap untuk menggabungkan komponen dengan finding; jangan menggabungkan anggota berdasarkan `outer_path`. Saat memvalidasi laporan, periksa provenansi arsip dan bahwa konten terkontain dalam root sumber yang sesuai, dan pertahankan kegagalan pemeriksaan tidak lengkap. Kolom aditif ini tidak mengubah validator konsumen yang ada secara otomatis, membuktikan bahwa setiap anggota diperiksa, atau memberikan alasan untuk mengekstrak atau mengeksekusi konten arsip.

## Invarian keamanan

- Anggota dibaca di memori. SkillSpector tidak pernah mengekstrak, merender, mengimpor, menginstal, atau mengeksekusi konten arsip.
- Jalur absolut, traversal induk, jalur kualifikasi drive, dan anggota tautan tidak diikuti.
- Berkas tersembunyi, kontainer yang diketahui, dan semua konten bersarang hanya lokal dan tidak pernah disertakan dalam permintaan LLM eksternal.
- Finding HIGH yang deterministik bertahan melalui meta-analisis LLM opsional.
- Hasil nol finding tidak membuat konten opak atau yang tidak diperiksa lengkap.

## Batas kumulatif

Pemeriksaan arsip menggunakan satu anggaran bersama untuk seluruh bundel skill. Membuka kontainer luar lainnya tidak mengatur ulang anggaran anggota, byte diperluas, atau waktu. scanner bundel dapat memberikan tunjangan artefak atau byte yang lebih kecil tersisa, dan batas waktunya selalu memiliki prioritas.

| Aspek | Batas | Lingkup |
|---|---:|---|
| Kedalaman kontainer | 3 | Satu rantai provenansi luar-ke-dalam |
| Anggota | 4,096 (dapat dikonfigurasi) | Semua kontainer luar dan bersarang secara rekursif gabungan |
| Byte anggota diperluas | 25 MiB | Semua kontainer luar dan bersarang secara rekursif gabungan |
| Direktori pusat | 4 MiB | Setiap kontainer, diperiksa sebelum membuat objek metadata ZIP |
| Anggota diwujudkan | 1,000,000 bytes (dapat dikonfigurasi) | Setiap anggota |
| Rasio kompresi | 100:1 | Setiap anggota |
| Waktu dinding pemeriksaan | 5 detik | Semua kontainer luar dan bersarang secara rekursif gabungan |

Tingkat anggota yang dikonfigurasi dan tingkat 25 MiB juga dikurangi ke anggaran byte kanonis 10.000 artefak dan 64 MiB sisa scanner bundel. Anggota bersarang oleh karena itu tidak dapat memperoleh tunjangan baru setelah berkas biasa telah mengonsumsi sebagian anggaran bundel.

Sebelum pembaca ZIP Python dipanggil, SkillSpector memvalidasi catatan EOCD atau ZIP64 terminal, jumlah dan ukuran byte direktori pusat yang dideklarasikan, dan urutan sebenarnya header direktori pusat. Pemeriksaan pra-penerbangan ini mencegah jumlah entri palsu menyebabkan daftar metadata yang tidak terbatas. Bytes luar yang sudah dibatasi digunakan ulang dari cache bundel alih-alias dibaca kedua kalinya.

Ini adalah batas keamanan sumber daya, bukan konfigurasi kepercayaan. Sengaja bukan allowlist yang dikelola pengguna. Lihat [Batas Sumber Daya Analisis](ANALYSIS_RESOURCE_BOUNDS.md) untuk batas bundel, parser, ledger, dan finding yang mengapit.

## Perilaku kegagalan dan kelengkapan

Anggota yang rusak, terenkripsi, terpotong, tidak dapat dibaca, jalur tidak aman, tautan, tidak didukung, dan melebihi anggaran dicatat sebagai pengecualian ledger pemeriksaan. Anggota yang dapat dibaca mempertahankan byte mentah tepatnya dan tampilan terdekode hanya-lokal. Anggota yang tidak dapat dibaca mempertahankan catatan inventaris opak dengan disposisi `partial` atau `failed`; mereka tidak pernah direpresentasikan sebagai berhasil dianalisis.

Pemindaian melanjutkan dengan aman jika memungkinkan, tetapi konten yang diabaikan atau diperiksa secara parsial yang relevan membuat analisis tidak lengkap. Hasil yang sebaliknya akan `SAFE` dilaporkan sebagai paling sedikit `CAUTION`; verediksi MCP menetapkan `safe_to_install` ke `false`. Pengguna CLI dapat membuat analisis tidak lengkap sebagai gerbang gagal dengan `--fail-on-incomplete`. Pengecualian pemeriksaan dan jalur luar atau bersarang yang terpengaruh diangkat dalam output terminal, JSON, Markdown, dan SARIF.

Jika jalur disk asli yang mengandung `!/` memiliki identitas yang sama dengan anggota arsip, pemindaian mencatat `artifact_path_collision`, mempertahankan byte disk, dan menahan anggota arsip. Ini gagal pemindaian (keluar CLI 2 dan MCP `safe_to_install=false`). Ganti nama direktori yang diakhiri dengan `!` untuk menghilangkan ambigu. Nama direktori yang tidak bertabrakan yang diakhiri dengan `!` tetap valid. Berkas anggota yang bertabrakan ditahan; anggota keturunan yang berbeda tetap menerima analisis. Pengecualian untuk berkas yang ditahan atau keturunan duplikat yang dilewati dilaporkan terhadap kontainer arsipnya. Kesalahan format disk dan kontainer yang rusak tetap pada berkas disk, dan keturunan disk yang dianalisis tidak ditandai parsial hanya karena salinan arsip dilewati.

## SC9: Artefak Eksekutable Tersembunyi

SC9 adalah finding HIGH deterministik ketika konten eksekutable disembunyikan di dalam kontainer dokumen Office atau artefak tersembunyi/diuraikan. Eksekusi dibuktikan dari akhiran eksekutable, shebang, atau bit mode arsip. Dokumen benign tanpa anggota eksekutable tidak menghasilkan SC9. Roda Python (`.whl`) yang terlihat adalah kontainer ZIP di akhiran yang diharapkan: anggotanya diperiksa seperti anggota ZIP lainnya, dan roda sendirinya tidak membuatnya tersembunyi. Roda dengan awalan titik, atau berkas bernama `.whl` yang bukan arsip ZIP, tetap menyembunyikan anggotanya eksekutable.

SC9 melaporkan bukti dan risiko; tidak mengeksekusi anggota atau menetapkan keputusan instalasi.

Di akar pemindaian, skrip sumber yang terlihat di bawah `.agents/skills/<name>/` dan `.claude/skills/<name>/` tidak dianggap tersembunyi ketika direktori skill berisi manif `SKILL.md` atau `skill.md` reguler. Jalur ini tetap tersembunyi dan hanya-lokal: kontennya tidak dikirim ke LLM eksternal. Ketika analisis LLM diaktifkan, ledger pemeriksaan mencatat bahwa tinjauan LLM ditahan, sehingga laporan tidak menyimpulkan bahwa skrip tersebut menerima tinjauan semantik. Pengecualian sempit ini tidak mencakup nama skill tersembunyi, keturunan tersembunyi, shebang yang tidak cocok, tipe skrip yang tidak didukung, atau direktori klien bersarang.
