# SkillSpector 2.13.9

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.9.md)


Rilis patch ini memulihkan perilaku pemindai yang sudah terbit pada garis pemeliharaan 2.13. [Rilis 2.13.8 yang terbit](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.8)

## Perbaikan pemindai dan laporan

- Melindungi file input AISOP dari jalur output pindai dan basis yang merujuk padanya.
- Melanjutkan pindaian setelah tautan yang malformasi, membedakan bidang konfigurasi yang didokumentasikan dari rujukan file, dan melaporkan temuan MCP di lokasi JSON yang efektif.
- Menandai inspeksi sebagai parsial bila perintah Python yang diubah tetap tak terurai.
- Menerima lembar kerja Excel besar yang didukung untuk inspeksi dan mengklasifikasikan pengaturan printer yang terverifikasi dengan benar sambil tetap memeriksa instruksi untuk data pribadinya.
- Memulihkan pemrosesan terbatas untuk penanda pagar Markdown, proyeksi teks panjang, pencocokan deklarasi TypeScript, dan tujuan memori agen yang malformasi. Mempertahankan mode tujuan pada salinan shell yang dimodelkan dan mengenali token format `printf` yang di-escape yang didukung.

## Dependensi dan penyedia

- Mencatat setiap manifes dependensi yang dilewati saat batas pindai tercapai. Pertahankan batas yang dipulihkan, 64 advisories per versi paket. Rilis ini juga mendukung pindaian dengan snapshot OSV lokal. [#1187](https://github.com/NVIDIA/SkillSpector/pull/1187) · [#1111](https://github.com/NVIDIA/SkillSpector/pull/1111)
- Menyesuaikan permintaan tool-poisoning ke anggaran input model dan mencegah deadlock saat pembersihan metadata model.
- Memulihkan default native OpenAI dan Anthropic yang ada di 2.13.6. Pengguna dapat memilih model lain dengan `SKILLSPECTOR_MODEL`. GPT-6.1 Sol memerlukan setelan temperature untuk tidak diatur. Claude 5.5 native memerlukan temperature eksplisit yang bernilai `1.0`.

## Verifikasi rilis

- Menjalankan regresi yang tersimpan pada instalasi bersih dari wheel dan distribusi sumber kandidat. Membandingkan setiap hasil dengan rilis terbit yang diverifikasi checksum dan telah melewati pemeriksaan yang sama.
- Menyertakan persetujuan rekan pada PR rilis akhir yang menargetkan `main`. Membuat tag rilis pada commit merge yang disetujui dan mempublikasikan distribusi persis yang telah lulus.
