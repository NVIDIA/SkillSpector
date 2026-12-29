# Pemeriksaan isi dependensi npm yang dikunci

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../DEPENDENCY_CONTENT_INSPECTION.md)

Pemeriksaan advisory mengidentifikasi rilis rentan yang dikenal. Secara otomatis, pemeriksaan ini tidak meninjau sumber yang dikirim dalam paket eksternal. Aktifkan pemeriksaan isi:

```bash
skillspector scan ./my-skill --inspect-dependencies --no-llm \
  --fail-on-incomplete --format json
```

Flag ini juga berlaku untuk setiap anak pemindaian rekursif dan untuk sumber eksternal yang diikuti dengan `--transitive`. Graf dependensi npm berasal dari lockfile yang dipilih; `--transitive` tidak diperlukan untuk memeriksa paket transitif yang tercatat. Mode Registry MCP menolak flag ini. Pemanggil grafik langsung dapat mengatur `inspect_dependencies: True`; alat MCP tidak mengekspos argumen baru.

## Artefak yang didukung

- `package-lock.json` dan `npm-shrinkwrap.json`, versi lockfile 2 dan 3. Shrinkwrap sibling diutamakan di atas package lock.
- URL `.tgz` HTTPS tepat pada `registry.npmjs.org`, dengan SHA-512 SRI yang valid. Pengalihan registry, kredensial, string kueri, host alternatif, HTTP, jalur lokal, dependensi Git, tautan workspace, dan entri lock yang dibundel tidak didukung dan menghasilkan pemeriksaan tidak lengkap.
- Setiap entri paket yang tercatat, termasuk paket pengembangan dan opsional serta instalasi transitive bersarang. Alias mempertahankan nama paket sebenarnya artefak dan semua lokasi instalasi lockfile. Artefak locked yang identik diperiksa sekali dalam satu pemanggilan.

scanner menggunakan bytes lockfile yang di-cache dari penemuan bundel. scanner menolak JSON rusak atau kunci duplikat, versi lockfile yang tidak didukung, dan ketidaksetaraan antara deklarasi dependensi manif paket sibling dan root lockfile. Manif di direktori lain tidak bisa meminjam lockfile proyek. Meminta pemeriksaan tanpa lockfile yang tersedia mencatat cakupan tidak lengkap.

Pengundah tidak memanggil npm, menyelesaikan versi, membaca `.npmrc`, menggunakan cache pengelola paket, atau mewarisi konfigurasi proxy dan kredensial. Pencarian DNS memiliki waktu tunggu proses sendiri; akuisisi menentukan alamat publik yang divalidasi sambil mempertahankan verifikasi sertifikat TLS registry dan SNI. Pengalihan dan pengkodean konten HTTP ditolak. Bytes yang diunduh harus cocok dengan digest SHA-512 yang tercatat sebelum artefak mencapai pekerja pemeriksaan. Nama dan versi `package.json` paket itu sendiri juga harus cocok dengan identitas locked-nya.

Akuisisi HTTP berjalan dalam proses pengundah sekali pakai. Induk menekankan batas waktu absolut dependensi/workflow yang tersisa melalui startup proses, koneksi, TLS, header respons, streaming tubuh, dan pembersihan klien, serta membunuh dan mereap pengundah saat timeout. Aliran lambat tidak dapat memperpanjang batas waktu dengan mengirim bytes dalam setiap waktu tunggu baca. Akuisisi yang gagal secara konservatif menagih tunjangan byte unduhan yang diberikan saat konsumsi tepat tidak tersedia.

## Analisis statis dan isolasi

Kode paket tidak pernah diinstal atau dieksekusi. Setiap tarball terverifikasi diserahkan ke proses Python terisolasi baru dengan lingkungan minimal. Setelah impor scanner terpercaya, pekerja menutup deskriptor berkas tambahan dan memasang allowlist syscall seccomp Linux yang disinkronkan di seluruh threadnya. Allowlist menolak akses sistem berkas, jaringan, proses baru, dan eksekusi. Tidak ada anggota arsip yang ditulis ke disk. Jika isolasi ini tidak dapat terbentuk, pemeriksaan gagal dalam mode tertutup dengan `dependency_sandbox_unavailable`.

Pekerja ini saat ini memerlukan Linux pada x86-64 atau AArch64 dan kernel yang mengizinkan sinkronisasi filter seccomp. Platform lain mempertahankan pemindaian SkillSpector biasa; pemeriksaan dependensi yang diminta tetap tidak lengkap.

Ekstensi teks UTF-8 yang didukung adalah `.js`, `.mjs`, `.cjs`, `.ts`, `.json`, `.py`, `.sh`, `.bash`, `.zsh`, `.ps1`, `.md`, `.markdown`, `.txt`, `.yaml`, `.yml`, dan `.toml`; berkas lisensi dan pemberitahuan konvensional juga diperiksa. Pekerja menggunakan analisis pola data-exfiltration, privilege-escalation, dan supply-chain yang sudah ada. Ini mendekode setiap perintah skrip npm, termasuk hook instalasi dan perintah yang dicapai melalui `npm run`, sambil mempertahankan nama skrip dan lokasi properti `package.json` asli dalam finding.

Isi dependensi hanya menerima analisis statis lokal. Tahap ini tidak mengirimnya ke penyedia LLM, melakukan permintaan tambahan, atau menjalankan YARA. Analisis biasa pada skill tetap mengikuti pengaturan LLM, YARA, dan OSV yang ada. Gunakan `--no-llm` untuk menjaga analisis sumber biasa tetap lokal.

Jalur tidak aman, anggota duplikat, tautan, berkas khusus, arsip rusak, payload trailing yang tidak diperiksa, pengkodean yang tidak didukung, modul native, biner, dan format lain yang tidak didukung tetap terlihat sebagai celah pemeriksaan. scanner tidak mengambil payload tambahan yang dinamai dalam skrip instalasi atau dihasilkan saat runtime.

## Limit

| Sumber daya | Batas default |
|---|---:|
| Entri locked yang dipertimbangkan | 128 per pemanggilan |
| Lockfile yang dipertimbangkan | 128 per pemanggilan |
| Bytes lockfile atau manif sibling | 1 MiB masing-masing |
| Bytes yang diunduh | 32 MiB total; 8 MiB per artefak |
| Bytes tar terdekompresi | 64 MiB total; 16 MiB per artefak |
| Header arsip yang dipertimbangkan | 4,096 total; 1,024 per artefak |
| Bytes sumber per anggota | 1 MiB |
| Rasio kompresi | 200:1 |
| Skrip paket terdekode | 128 per paket |
| Finding | 1,000 per pemanggilan |
| Waktu dinding lepas dependensi | 120 detik |
| Waktu dinding pekerja | 30 detik, termasuk startup |
| Waktu CPU pekerja | 30 detik |
| Ruang alamat pekerja | 1 GiB |
| Keluaran pekerja | 4 MiB |

Anggaran waktu, byte, dan artefak alur kerja bersama yang tersisa dapat mengurangi tunjangan ini. Unduhan dan bytes tar terdekompresi keduanya mengkonsumsi byte alur kerja bersama. Pekerja yang gagal secara konservatif mengkonsumsi tunjangan perluasan yang diberikan; tidak dapat memperoleh anggaran baru melalui kegagalan berulang. Akuntansi byte membatasi pekerjaan input, bukan semua overhead objek Python.

Empat pengaturan lingkungan menyesuaikan batas dependensi agregat. Setiapnya dibaca pada waktu pemindaian; nilai tidak valid, non-positif, dan non-terhingga mempertahankan default:

| Pengaturan | Default |
|---|---:|
| `SKILLSPECTOR_MAX_DEPENDENCY_INSPECTION_PACKAGES` | `128` |
| `SKILLSPECTOR_MAX_DEPENDENCY_INSPECTION_SECONDS` | `120` |
| `SKILLSPECTOR_MAX_DEPENDENCY_INSPECTION_DOWNLOAD_BYTES` | `33554432` |
| `SKILLSPECTOR_MAX_DEPENDENCY_INSPECTION_EXPANDED_BYTES` | `67108864` |

Jumlah lockfile mengikuti batas entri paket. Menaikkan batas agregat tidak menaikkan batas per-artefak, pekerja, laporan, atau plafond alur kerja bersama. Pemanggil Python `inspect_dependencies` dapat menyediakan instance `DependencyInspectionLimits` untuk batas per-panggilan yang lebih ketat.

## Laporan dan kelengkapan

Finding dependensi muncul dalam laporan terminal, JSON, Markdown, dan SARIF. Setiapnya membawa nama paket, versi, digest SHA-256 artefak yang tepat, referensi lockfile, dan lokasi sumber. Identitas artefak juga mencakup sidik jari finding. Proyeksi skrip mengidentifikasi properti manif paket aslinya dan baris yang sesuai dalam perintah terdekode.

`analysis_completeness.dependency_inspection` melaporkan `not_requested`, `completed`, atau `partial`, dengan catatan dan artefak terbatas. Gagal dan kerja yang tidak didukung juga muncul dalam catatan lengkap kanonis dan inventaris cakupan. Konten yang tidak diperiksa tidak dapat dihitung sebagai terpenuhi sepenuhnya. Finding yang ada bertahan setelah kegagalan artefak nanti. Penghitung byte diagnostik yang diakhiri dengan `_charged` dapat mencakup reservasi anggaran konservatif setelah kegagalan.

Pemeriksaan dependensi yang diminta namun tidak lengkap mencegah rekomendasi `SAFE` dan menjaga `safe_to_install` false di tempat verediksi itu diekspos. `--fail-on-incomplete` juga menyebabkan status keluar CLI yang gagal. Dengan flag dinonaktifkan, laporan secara eksplisit menunjukkan bahwa pemeriksaan isi dependensi tidak diminta.

Verifikasi integritas menetapkan korespondensi dengan lockfile, bukan kepercayaan penerbit atau keamanan paket. Cakupan terbatas pada entri lock yang tercatat dan analisis statis yang didukung yang diuraikan di sini. Ini tidak menyangkan kelengkapan grafik lockfile atau bahwa instalasi di masa depan akan hanya menggunakan artefak yang diperiksa.
