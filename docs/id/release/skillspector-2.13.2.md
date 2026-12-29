# SkillSpector 2.13.2

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.2.md)


Rilis patch ini mengonfirmasi ke rilis pemeliharaan v2.13.1 yang sudah terbit dan mem-backport tiga perbaikan untuk laporan analisis tidak lengkap yang salah. Rilis ini mempertahankan perbaikan pemeliharaan yang ada, lock dependensi pihak ketiga, dan default penyedia.

## Perbaikan

- [#779](https://github.com/NVIDIA/SkillSpector/pull/779): Mengenali bungkus perintah (command wrappers) tanpa perintah yang dibungkus di batas klausul yang terbukti. Sel sel tabel Markdown dan rujukan sumber biasa ke `timeout`, `sudo`, `nice`, dan `xargs` tidak lagi memicu laporan batas parser yang salah. Redireksi, potongan yang belum selesai, dan perintah dalam klausul berikutnya tetap mempertahankan pemeriksaan yang ada.
- [#917](https://github.com/NVIDIA/SkillSpector/pull/917): Menganggap `sudo -n` sebagai flag dan mengurai redireksi deskriptor seperti `2>&1` sebagai operator yang lengkap. Menyelaraskan batas batch MCP TP4 dengan batas 128 file yang ada sehingga input yang didukung tidak terpotong terlalu awal setelah 64 batch. Batas byte, token, deklarasi, file, runtime, dan error penyedia tetap ditegakkan.
- [#921](https://github.com/NVIDIA/SkillSpector/pull/921): Mengenali pesan template langsung pada impor assertion bawaan Node yang terverifikasi, menghindari batas substitusi shell yang salah di helper JavaScript. Mengklasifikasikan file `.mjs` dan `.cjs` secara konsisten, termasuk anggota arsip. Temuan keamanan asli dan lokasi sumbernya tetap dipertahankan. Sintaksis ambigu, alias atau mutasi assertion, interpolasi efektif, dan batas yang terlampaui tetap konservatif; TypeScript mempertahankan jalur parser yang ada.

## Cakupan dan peningkatan

Koreksi JavaScript adalah bukti pesan assertion yang terbatas, bukan parser JavaScript atau analisis alur data secara umum. Rilis ini mengasumsikan semantik assertion bawaan yang biasa dan tidak membuktikan ketiadaan mutasi runtime arbitrer atau getter objek. Temuan yang ada dan keterbatasan inspeksi independen tetap terlihat; perbaikan ini tidak menonaktifkan respons penyedia yang malformasi.

Regenerasi dan tinjau basis temuan yang terikat versi secara tepat untuk 2.13.2, bukan memberi label ulang basis dari versi scanner lain. Rilis GitHub menyediakan wheel dan distribusi sumber; alur publikasi tidak mempublikasikan ke PyPI.
