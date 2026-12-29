# SkillSpector 2.13.5

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.13.5.md)


Rilis pemeliharaan ini meningkatkan pemrosesan terbatas dan inspeksi skill besar, data terstruktur, dan artefak hasil yang didukung. Rilis ini mempertahankan default penyedia, perlindungan file keluaran, pemulihan respons, dan penanganan metadata Office pasif dari 2.13.4.

## Perbaikan

- Memperbaiki kepemilikan sumber dan rekonstruksi di seluruh input shell, Markdown, Python, JavaScript, JSON, dan YAML yang didukung.
- Memperbaiki cakupan terbatas untuk input terstruktur besar dan artefak bersarang, dengan diagnostik eksplisit untuk sintaksis yang tidak didukung dan batas yang terlampaui.
- Mempertahankan temuan keamanan di seluruh tampilan terdekode dan artefak shell yang dihasilkan.
- Memperbaiki provenance laporan, penyunyupan, dan akuntabilitas kelengkapan inspeksi.
- Mempertahankan pemeriksaan alias keluaran untuk input terstruktur dan bukti metadata yang terbatas.
- Menjaga perintah pemindai kanonik dan pemilihan penyedia pada integrasi OpenCode dan Pi.

## Cakupan dan peningkatan

Dukungan parser dan arsip tetap terbatas. Ketergantungan yang tidak tersedia, perilaku runtime yang tak terbukti, konten yang tidak didukung, anggaran yang terlampaui, dan kegagalan penyedia tetap memiliki diagnostik eksplisit. Peringatan atau penilaian tidak lengkap bukan bukti bahwa sebuah skill aman.

Konsumen yang ada harus terus menangani `complete_with_caveats` dan memeriksa diagnostik cakupan. Memperbarui pemindai tidak mengubah kebijakan peringatan atau gerbang downstream. Tinjau basis yang terikat versi saat meng-upgrade.

Aset rilis GitHub berisi wheel dan distribusi sumber. Alur ini tidak mempublikasikan ke PyPI.
