# SkillSpector 2.13.4

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.4.md)


Rilis pemeliharaan ini mencakup perbaikan v2.13.3 dan perbaikan terpilih pada kompatibilitas penyedia, inspeksi sumber, dan pemulihan respons AI yang malformasi.

## Perbaikan

- [#806](https://github.com/NVIDIA/SkillSpector/pull/806): kompatibilitas penyedia dan respons terstruktur untuk GPT-6.1 Sol dan Claude Opus 5.5 di seluruh rute yang didukung.
- [#947](https://github.com/NVIDIA/SkillSpector/pull/947), [#950](https://github.com/NVIDIA/SkillSpector/pull/950), dan [#973](https://github.com/NVIDIA/SkillSpector/pull/973): parsing terbatas untuk shell, PowerShell, template JavaScript, string Python, dan dokumentasi Markdown.
- [#974](https://github.com/NVIDIA/SkillSpector/pull/974): memeriksa helper shell hasil dan sumber arsip yang didukung tanpa mengeksekusi kode yang diunggah. Ketergantungan di luar skill yang diunggah dan perilaku runtime yang tak terbukti tetap tidak lengkap.
- [#997](https://github.com/NVIDIA/SkillSpector/pull/997) dan [#999](https://github.com/NVIDIA/SkillSpector/pull/999): membedakan sintaksis yang tidak didukung, batas parser yang tak terurai, dan batas daya yang terlampaui.
- [#1000](https://github.com/NVIDIA/SkillSpector/pull/1000): inspeksi TAR/GZIP terbatas dengan akuntansi eksplisit untuk anggota arsip yang dihilangkan.
- [#979](https://github.com/NVIDIA/SkillSpector/pull/979), [#998](https://github.com/NVIDIA/SkillSpector/pull/998), dan [#1007](https://github.com/NVIDIA/SkillSpector/pull/1007): mempertahankan detail kegagalan penyedia, membatasi retry, dan membedakan gangguan dari temuan keamanan.
- [#1011](https://github.com/NVIDIA/SkillSpector/pull/1011): parsing JavaScript modern dan klasifikasi lebih sempit aset presentasi pasif dan metadata pemformatan.
- [#1014](https://github.com/NVIDIA/SkillSpector/pull/1014): pemulihan bersama penilaian AI yang malformasi, termasuk permintaan teks biasa dan permintaan bidang individual. Temuan yang dipulihkan tetap terlihat. Respons yang hanya pemformatan dan tidak dapat diverifikasi membawa peringatan eksplisit dan mempertahankan cakupan yang tidak terverifikasi; penolakan, kegagalan penyedia, dan celah inspeksi yang tidak berkaitan tetap mempertahankan diagnostik terpisahnya.
- Koreksi hitungan advisory terbatas dari [#1010](https://github.com/NVIDIA/SkillSpector/pull/1010), ditambah prasyarat literal, dokumentasi, rujukan, dan pola teks yang diperlukan. Pengecualian docstring Python yang lebih luas dari PR tersebut tidak diikutkan.

Koreksi integrasi mempertahankan temuan objek tunggal yang malformasi, menghindari pemindaian komentar shell yang berulang, dan membatasi kepemilikan metadata dekode tanda tangan ke batas parser sambil mempertahankan pemeriksaan pada bidang yang tidak dikenal dan payload terdekode. Perlindungan allowed-tools dan perlindungan file keluaran yang terbatas pada cabang pemeliharaan dipertahankan. Pagar daftar Markdown berakhir pada daftar pengelupainya, sehingga prosa berikutnya tidak memperpanjang string shell. Distribusi sumber berisi paket runtime dan metadata paket publik.

## Cakupan dan peningkatan

Rilis ini tidak menyelesaikan setiap keterbatasan parser atau menjamin bahwa setiap skill besar selesai. Batas file, arsip, konten yang dipertahankan, laporan, dan waktu tetap ditegakkan. Dukungan kontainer tambahan dapat mengonsumsi anggaran byte bersama dan menggeser anggota yang sudah diperiksa pada input besar; penyisipan tersebut tetap tidak lengkap secara eksplisit, dan temuan yang menghilang di balik batas bukan perbaikan keamanan.

Konsumen downstream memerlukan penanganan yang kompatibel untuk `complete_with_caveats` dan kebijakan peringatan pemulihan pemformatan. Hanya memperbarui pemindai saja tidak mengubah keputusan evaluator untuk memblokir inspeksi tidak lengkap. Beberapa konsumen juga perlu penanganan terpisah untuk aset BMP pasif di dalam arsip grafik.

Regenerasi dan tinjau basis temuan yang terikat versi untuk 2.13.4. Artefak rilis diterbitkan di GitHub sebagai wheel dan distribusi sumber; alur ini tidak mempublikasikan ke PyPI.
