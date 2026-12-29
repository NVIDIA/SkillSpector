# SkillSpector 2.13.8

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.8.md)


Rilis patch ini berdasar pada v2.13.7 dengan perbaikan untuk inspeksi arsip, parsing perintah, laporan SARIF rekursif, dan diagnostik startup pindai Windows. [Rilis v2.13.7 yang terbit](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.7)

## Pemindai dan perbaikan laporan

- Memeriksa zipapps Python standar, termasuk file `.pyz` dan `.pyzw` dan arsip dengan shebang Python. Mengenali wheel Python sebagai kontainer ZIP yang diharapkan dan menangani arsip ZIP64 dengan rekaman checkpoint opsional. [#1260](https://github.com/NVIDIA/SkillSpector/pull/1260), [#1140](https://github.com/NVIDIA/SkillSpector/pull/1140), [#1176](https://github.com/NVIDIA/SkillSpector/pull/1176)
- Mengenali contoh pagar Markdown literal, termasuk penanda berspasi dan contoh format inline. Rentang yang memuat perintah dan perintah runtime yang tak terurai tetap mempertahankan pemeriksaan yang ada. [#1260](https://github.com/NVIDIA/SkillSpector/pull/1260), [#1261](https://github.com/NVIDIA/SkillSpector/pull/1261)
- Menangani pengutipan direktori `if exist` CMD dan pemanggilan shell `command` yang hanya berisi redireksi. Menghindari temuan perintah destruktif untuk flag `--rm` Docker dan mengurangi temuan kebocoran konteks yang salah untuk token sesi dan kata yang dipecah. [#1201](https://github.com/NVIDIA/SkillSpector/pull/1201), [#1173](https://github.com/NVIDIA/SkillSpector/pull/1173), [#1221](https://github.com/NVIDIA/SkillSpector/pull/1221), [#1237](https://github.com/NVIDIA/SkillSpector/pull/1237)
- Mendeteksi unggahan keluar yang dibuat dengan klien HTTP Ruby dan Go yang didukung. [#1094](https://github.com/NVIDIA/SkillSpector/pull/1094)
- Menunjuk diagnostik cakupan SARIF rekursif ke file yang menghasilkan temuannya. [#1195](https://github.com/NVIDIA/SkillSpector/pull/1195)
- Melaporkan pengaturan agen terbundel yang secara eksplisit menonaktifkan sandboxing. [#1204](https://github.com/NVIDIA/SkillSpector/pull/1204)

## Dokumentasi

- Menjelaskan cara menafsirkan skor risiko dan tingkat keparahan temuan dalam laporan. Mendokumentasikan input file HTTPS langsung untuk transpor HTTP MCP dan menjelaskan suffix ZIP mana yang diharapkan pemindai. [#1192](https://github.com/NVIDIA/SkillSpector/pull/1192), [#1193](https://github.com/NVIDIA/SkillSpector/pull/1193), [#1140](https://github.com/NVIDIA/SkillSpector/pull/1140)
- Memperbarui instruksi Skill Inspector yang terbundel untuk menyelesaikan dan memindai artefak yang dipasang yang dipilih pengguna. [#1119](https://github.com/NVIDIA/SkillSpector/pull/1119)
- Mendokumentasikan prasyarat dan workaround Application Control Windows untuk ekstensi native yang dibatasi kebijakan. [#1167](https://github.com/NVIDIA/SkillSpector/pull/1167)

## Perbaikan CLI dan dependensi

- Menamakan modul native yang dibatasi saat alur pindai tidak dapat dimulai. Pindai rekursif berhenti ketika modul yang dibatasi mencegah pemuatan alur dan melanjutkan melewati kesalahan yang hanya lokal pada satu skill. [#1167](https://github.com/NVIDIA/SkillSpector/pull/1167)
- Menolak jumlah pekerja batch yang bukan positif dan pemilih aturan basis yang bukan string dengan kesalahan validasi yang jelas. [#1200](https://github.com/NVIDIA/SkillSpector/pull/1200), [#1216](https://github.com/NVIDIA/SkillSpector/pull/1216)
- Membaca manifes dependensi dengan byte order mark UTF-8, melewati rentang persyaratan di lockfile npm saat memeriksa dependensi tanpa pembenaran, dan memulihkan batas OSV 64 ID kerentanan per versi paket. [#1163](https://github.com/NVIDIA/SkillSpector/pull/1163), [#1105](https://github.com/NVIDIA/SkillSpector/pull/1105), [#1187](https://github.com/NVIDIA/SkillSpector/pull/1187)

## Alat bantu rilis

- Menambahkan opsi alur kerja rilis untuk memverifikasi dan mengunggah distribusi GitHub yang sudah terbit ke indeks paket yang dikonfigurasi, dengan wheel dan distribusi sumber diperiksa terhadap hash yang disetujui. [#1186](https://github.com/NVIDIA/SkillSpector/pull/1186)

Tinjau basis yang terikat versi saat meng-upgrade dari v2.13.7.
