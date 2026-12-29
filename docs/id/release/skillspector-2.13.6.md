# SkillSpector 2.13.6

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.6.md)


Rilis pemeliharaan ini berdasar pada v2.13.5 dan memperbaiki inspeksi statis yang tidak lengkap pada metadata JSON lengkap yang berisi nama bungkus shell bersih.

## Perbaikan

- [#1123](https://github.com/NVIDIA/SkillSpector/pull/1123): Nilai JSON lengkap seperti `{"name":"nice"}` dan `{"keywords":["sudo"]}` tidak lagi memicu diagnostik `static_parse_limit` / `command_word_boundary` yang salah. Batas nilai JSON yang terverifikasi menetapkan kapan nama bungkus bersih tidak memiliki operand. Argumen perintah, bungkus yang dipilih saat runtime, opsi yang dikonsumsi, input yang terpotong, dan fragmen shell yang tak terurai tetap mempertahankan pemeriksaan dan diagnostik inspeksi tidak lengkap yang ada.

## Pembaruan minor

- [#807](https://github.com/NVIDIA/SkillSpector/pull/807): Memperbaiki dua tautan panduan pengembangan menuju modul sumber dasar analyzer LLM bersama.
- [#423](https://github.com/NVIDIA/SkillSpector/pull/423): Mendokumentasikan ambang `--min-coverage`, cakupan anak rekursif, dan penanganan skill yang dihilangkan.
- [#685](https://github.com/NVIDIA/SkillSpector/pull/685): Memperbaiki panduan remediasi hak istimewa minimum agar menuntut tinjauan kemampuan yang diperlukan dan enforcemen host sebelum menyetujui alat atau mengubah deklarasi izin.
- [#816](https://github.com/NVIDIA/SkillSpector/pull/816): Mendokumentasikan provenance anggota arsip JSON dan cara konsumen seharusnya menafsirkan lokasi komponen virtual.

## Cakupan dan peningkatan

Konten yang tidak didukung, anggaran yang terlampaui, perilaku runtime yang tak terbukti, dan kegagalan penyedia tetap merupakan keterbatasan inspeksi yang eksplisit. Konsumen yang ada harus terus menangani `complete_with_caveats` dan meninjau diagnostik cakupan. Tinjau basis yang terikat versi saat meng-upgrade.

Aset rilis GitHub berisi wheel dan distribusi sumber. Alur ini tidak mempublikasikan ke PyPI.
