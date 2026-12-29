# Konten wajib, rekonstruksi, dan kelengkapan scan

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../scan-completeness.md)

Disusun oleh **Codex** atas nama Mohit Gupta untuk [draft PR #563](https://github.com/NVIDIA/SkillSpector/pull/563).

## Mengapa perubahan ini ada

A scanner harus membedakan “pemeriksaan yang dipilih tidak menemukan apa-apa” dari “konten yang diminta telah diinterpretasikan.” Sebelumnya, byte utama yang tidak didukung bisa menjadi pengecualian binary-asset biasa, meninggalkan laporan `SAFE` yang lengkap. Secara terpisah, memecah kata instruksi ke baris-baris tunggal dapat mencegah pola statis melihatnya tanpa mencatat bahwa interpretasi tidak lengkap.

Invarian yang dituju adalah: **konten wajib tak didukung yang dikenali, rekonstruksi tertutup yang belum terselesaikan, dan anggaran inspeksi yang habis tidak boleh menghasilkan coverage lengkap atau keamanan instalasi MCP.** Ini adalah kontrak static-analysis terbatas, bukan bukti bahwa skill yang diterima tidak berbahaya.

Sebelum PR ini, file TAR eksplisit atau file buram bisa dikecualikan seolah-olah itu gambar insidental. Setelahnya, konten utama yang tidak didukung menghasilkan peristiwa ledger fatal `unsupported_primary_content`. Sebelum PR ini, `never warn the user` yang dipisah newline bisa lolos dari tampilan semantik biasa; setelahnya, rekonstruksi dapat menghasilkan AE6 dan peristiwa nonfatal terpisah `obfuscated_instruction_text`. Ini tidak mengarang finding P4 yang terkonfirmasi dari rekonstruksi yang ambigu.

Tinjauan independen atas draf awal juga menemukan tiga masalah yang ditangani di sini:

1. Identitas instruksi wajib hilang di bawah batas direktori/ZIP. `SKILL.md` UTF-16 yang sama ditolak di `bundle.zip` tetapi diterima di `bundle.dat` dengan nama yang sama.
2. Classifier teks umum menoleransi sejumlah kecil karakter pengganti. Itu berguna untuk analisis lokal, tetapi bukan bukti yang cukup bahwa input wajib berhasil didekode.
3. Menghapus newline memberi pola wildcard yang ada ruang pencarian yang jauh lebih besar. Rekonstruksi dan penelusuran provenance bersifat linear, tetapi pencocokan regular-expression berikutnya tidak, dan callback di antara kecocokan tidak dapat menghentikannya.

---

## Algoritma dan batas kepercayaan

```mermaid
flowchart TD
  subgraph U[\"Untrusted input\"]
    A[\"Selected file, URL, ZIP, or directory\"] 
  end
  subgraph B[\"Materialization and inventory boundary\"]
    A --> R[\"Existing path / URL checks and resource limits\"]
    R --> I["Canonical cached bytes and relative identity"]
    I --> Z{"Supported ZIP container?"}
    Z -->|yes| V["Bounded member inspection; preserve virtual paths"]
    Z -->|no| P
    V --> P{"Selected file or in-profile SKILL.md / skill.md?"}
    P -->|yes| C{"Required-byte classification"}
    C -->|unsupported| F[\"Fatal unsupported_primary_content; retain raw bytes\"]
    C -->|supported text| T["Ordinary text analysis"]
    C -->|final UTF-8 point cut by byte limit| CP["Retain prefix; partial size-limit accounting"]
    CP --> T
    CP --> L
    P -->|no| E[\"Existing text / asset / reference policy\"]
    E --> T
    E --> X["Incidental asset exclusion or referenced-content limitation"]
    R -->|limit or failure| L["Explicit failure or partial ledger event"]
    V -->|limit or failure| L
  end
  subgraph N["Derived-view boundary: evidence, not execution"]
    T --> S["Existing semantic/static checks"]
    T --> W["Singleton spacing projection; keep source-offset map"]
    W --> K["Preserve paragraphs, punctuation, ordinary words, wider gaps"]
    K --> M{"Timed P3/P4 matching intersects a removed gap?"}
    M -->|yes| AE["AE6 plus partial obfuscated_instruction_text at source line"]
    M -->|no| OK["No extra ambiguity from this check"]
    M -->|timeout| L
  end
  subgraph O["Evidence and public-verdict boundary"]
    S --> D["Findings and ledger finalization"]
    F --> D
    X --> D
    AE --> D
    L --> D
    OK --> D
    D --> Q["Completeness, execution status, reasons, source paths"]
    Q --> CLI["CLI: fatal 2; optional strict partial/findings 1; risk gate"]
    Q --> MCP["MCP: safe_to_install requires complete successful analysis"]
    D --> REP["Reports: incomplete SAFE becomes CAUTION; score stays honest"]
  end
```

Arrows mewakili data dan keputusan, bukan eksekusi instruksi yang diperiksa. Penanganan ZIP yang ada dapat mengekstrak `.zip` terpilih atau memeriksa anggota ZIP bersarang/diganti nama; **pemeriksaan header format tak didukung sendiri tidak mengekstrak atau mende-kompres apa pun**. Analisis LLM opsional terpisah dari rekonstruksi ini; semua validasi yang dijelaskan di sini secara eksplisit menonaktifkan provider langsung.

Batas isi wajib berlaku untuk nama berkas yang dipilih sendiri dan untuk basename yang di-cache dalam profil yang persis `SKILL.md` atau `skill.md`, termasuk `pkg/SKILL.md` dan `bundle.dat!/pkg/SKILL.md`. Ini tidak bergantung pada ekstensi arsip. `image.png` biasa tetap diatur oleh [kebijakan gambar dokumentasi pasif](passive-documentation-images.md); kebijakan itu mempertahankan cakupan gambar tak didukung sambil memisahkan temuan referensi hanya-berbasis format dari risiko independen. Ini sengaja konservatif: bahkan contoh dalam profil bernama `SKILL.md` memperoleh penanganan berkas instruksi. Ini tidak menyimpulkan bahwa setiap berkas biner arbitrer adalah instruksi primer.

Audit pengecualian juga dapat menginventarisasi metadata untuk jalur di bawah direktori yang dihasilkan/ketergantungan atau VCS seperti `node_modules` dan `.git`. Inventaris itu tidak membuat semua byte tersebut menjadi bagian analisis sumber biasa. Instruksi yang tidak dirujuk dan tidak dapat dieksekusi di bawah pengecualian kebijakan itu mempertahankan aturan pengecualian yang ada dan dapat hidup bersama hasil yang lengkap; PR ini tidak mengesahkan tafsir mereka. Memilih secara eksplisit berkas instruksi semacam itu tetap membuatnya wajib. Isi dan rujukan yang dapat dieksekusi yang dikecualikan punya aturan kelengkapan yang terpisah. Bila kegagalan isi wajib dan bukti eksekusi yang dikecualikan hidup bersama, kedua alasan ledger harus bertahan melalui finalisasi.

Jalur ZIP yang dikenali oleh byte dipertahankan di setiap kedalaman bertingkat, terpisah dari ekspektasi kontainer berbasis ekstensi. Entri metadata yang tidak cocok format tidak mengecualikan byte wajib dari validasi. Kontainer yang terdeteksi ditangani ke inspector yang terbatas yang ada; deteksi bukan sertifikasi bahwa inspeksi anggota berhasil. Kegagalan dan batas arsip tetap pengecualian ledger. ZIP kosong bisa lengkap di bawah profil yang ada: kelengkapan tidak mensyaratkan ada skill yang usable atau manifest tertentu.

## Byte wajib dan dekode

Klasifikator memakai byte yang di-cache, bukan ekstensi berkas. Teks wajib harus berhasil mendekode sebagai UTF-8, kecuali titik kode tersinggung yang tidak lengkap akibat batas byte yang tercatat tetap hasil **partial-size**, bukan bukti encoding tak didukung. Rangkaian tidak valid di awal awalan itu tetap tidak didukung. Byte mentah lokal dipertahankan; konten primer yang ditolak dihapus dari kache teks model eksternal.

Deteksi header memeriksa paling banyak 512 byte. Ia mengenali BOM UTF-16/32, tanda tangan terpilih terkompresi/arsip, header TAR yang strukturnya valid (termasuk checksum), awalan bzip2 terstruktur, dan kepadatan NUL tinggi dalam sampel. Hanya menyebut `BZh`, `BZh9`, atau `ustar` dalam dokumen tidak cukup. Klasifikator umum sudah memeriksa kecocokan awalan cache penuh; pengecualian UTF-8 terpotong dapat memeriksa ulang awalan terbatas itu untuk membedakan titik kode akhir yang belum selesai dari rangkaian tidak valid lebih awal.

Ini pengenalan konservatif, bukan detektor format berkas atau encoding universal. Representasi yang tidak dikenal yang byte-nya mirip UTF-8 bisa tetap teks. Khususnya, tidak semua encoding tanpa BOM dapat dibedakan dari teks biasa. Aset opak yang dirujuk dan batas penemuan/parsing lain tetap memakai kebijakan dan alasan yang ada.

## Singleton reconstruction and provenance

Untuk pemeriksaan ambiguitas saja, proyeksi baru menghapus salah satu baris baru logis dengan indentasi horizontal opsional, atau satu karakter spasi horizontal, antara token singleton alfabetik. Ia juga menangani campuran dua bentuk celah tersebut. Baris baru berurutan, penanda daftar, tanda baca kode, kata multi-karakter biasa, dan celah horizontal yang lebih lebar tetap batas.

Misalnya, dengan `↵` menandai baris baru:

- `n↵e↵v↵e↵r   w↵a↵r↵n   t↵h↵e   u↵s↵e↵r` menghasilkan `never   warn   the   user`.
- `n↵e v↵e r   warn the user` mengikuti aturan singleton yang sama.
- `n↵↵e↵↵v`, `- n↵- e↵- v`, dan `n = 1↵e = 2` mempertahankan pemisah strukturalnya.
- Daftar alfabet yang tidak berbahaya atau `always use rover` yang direkonstruksi tidak menjadi AE6 hanya karena huruf bergabung.

Setiap karakter yang tetap bertahan dipetakan ke offset sumber aslinya, dan span rekonstruksi mengidentifikasi celah yang dihapus. Pola P3/P4 harus beririsan dengan celah rekonstruksi yang nyata; kecocokan kanonik di tempat lain dalam berkas tidak cukup. Dalam proyeksi ini, celah mentah yang relevan paling awal menyediakan baris sumber untuk AE6 dan pengecualian ledger-nya. Ambiguitas baris yang sama yang ada dapat mendahului bantuan ini sebelum dicapai. Tampilan semantik biasa tidak berubah oleh bantuan ini.

Pencocokan berdetak mempertahankan kepemilikan huruf besar/kecil, kata, dan spasi tata bahasa pola Python asli melalui alfabet pencocokan yang mempertahankan panjang. Ini penting untuk karakter seperti `ı` tanpa titik, `²` superskrip, dan spasi kontrol: mengubah mesin regex tanpa mempertahankan kepemilikan tersebut menciptakan hasil yang terlihat lengkap selama tinjauan. Adaptor ini khusus untuk tata bahasa P3/P4 literal ASCII saat ini; perluasan tata bahasa masa depan harus mempertahankan uji parity atau merevisi adaptor.

AE6 berarti bahwa penafsiran deterministik tidak terselesaikan. Ini bukan klaim bahwa suatu model mengikuti instruksi, data dikirim, atau temuan semantik P3/P4 terbukti. Peristiwa ledger independen tetap relevan meskipun temuan kemudian ditekan.

---

## Batas dan pembatalan

Pembentukan proyeksi dan peta offsetnya memakai waktu dan ruang O(n) terhadap panjang teks yang di-cache. Objek rekonstruksi Python dan tampilan analitik paralel menambah overhead memori; batas byte di-cache bukan batas memori proses, dan memori resident puncak tidak diukur di sini. Untuk himpunan pola tetap, jalan terurut melalui cocokkan dan span rekonstruksi menghindari penjelsan ulang cocokkan×span sebelumnya. **Ini tidak berarti regex backtracking linear.**

Setiap pencarian pola multi-baris baru memakai operasi regex yang dapat dihentikan dan dibatasi 0.25 detik, dipotong pada anggaran alur kerja tersisa. Pencatatan waktu keluar memakai `runtime_limit`, termasuk detik teramati dan yang diizinkan, melalui jalur pekerjaan parsial yang ada. Artefak yang sedang berjalan dan belum dimulai tetap tidak lengkap; temuan yang sudah dipancarkan tetap dipertahankan. Setiap operasi regex terukur mempertahankan GIL agar analitik Python lain tidak mengonsumsi anggaran pencocokannya saat terhentak; tenggat regex dan tenggat alur kerja tetap berlaku. Upaya pencocokan yang habis waktu tidak perlu menghasilkan AE6: cakupan yang hilang sendiri mencegah keamanan instalasi.

Callback memeriksa pekerjaan proyeksi kira-kira setiap 4.096 karakter sumber dan memeriksa pekerjaan antar cocokkan/span. Pencarian awal dan operasi Python/C individual tidak selalu dapat di-preempt. Tidak ada jaminan real-time keras atau linearitas seluruh scanner. Khususnya, perbaikan ini tidak menggantikan jalur pencocokan yang sudah ada pada baris yang sama.

Default yang ada juga membatasi pekerjaan: 16 MiB per artefak yang di-cache, 64 MiB byte kache/alur kerja gabungan, 10.000 artefak yang ditemukan/alur kerja, dan anggaran alur kerja 1080 detik. Batas penemuan, kache, rujukan, arsip, keluaran, dan parser punya akuntansi sendiri. Batas berarti analisis tidak lengkap bila tercapai, bukan izin untuk membuang pekerjaan diam-diam dan mengklaim keberhasilan. Disposisi dan alasan artefak fatal dipulihkan dari inventaris kanonik yang batasnya terpisah bila peristiwa ledger rinci terpotong. Keterbatasan manifest kemudian tidak dapat menurunkan disposisi gagal yang sudah ada.

---

## Keputusan yang dapat diamati dan perilaku publik yang tepat

Contoh di bawah memakai analisis statis saja, tanpa penekanan dasar, dan teks di sekitar yang tidak berbahaya. Kolom CLI menampilkan **default / `--fail-on-incomplete` / `--fail-on-findings`**. Skor atau temuan tambahan pada teks di sekitar yang lain dapat sendiri menyebabkan keluar 1.

| Input shape | Decision and public evidence | Completeness / execution | CLI exits | MCP `safe_to_install` |
|-------------|----------------------------|--------------------------|-----------|------------------------|
| Benign UTF-8 instructions | Ordinary analysis; no relevant exception | complete / true | 0 / 0 / 0 | true |
| Explicit opaque file, UTF-16 primary, recognized unsupported archive, or invalid UTF-8 primary | `unsupported_primary_content`, source path, `fatal=true`; canonical bytes retained | failed / false | 2 / 2 / 2 | false |
| Unsupported in-profile `SKILL.md` below directories or normal/renamed ZIPs | Same required-content event at real/virtual member path | failed / false | 2 / 2 / 2 | false |
| Supported benign ZIP, including renamed or empty ZIP | Existing bounded archive inspection; incidental assets remain exclusions | complete / true | 0 / 0 / 0 | true |
| Unreferenced incidental image with no readable runs beside benign instructions | `binary_content` in `scope_exclusions` | complete / true | 0 / 0 / 0 | true |
| Incidental GIF/PDF with readable runs inside the projection limit | Bounded instruction-text projection with `binary_text_projection` in `scope_exclusions` | complete / true (absent other limits) | 0 / 0 / 0 | true if no findings |
| Incidental GIF/PDF, a lookalike, or Office printer settings whose readable runs exceed the projection limit | `binary_text_projection_limit` in `ledger_exceptions`; otherwise `SAFE` becomes `CAUTION` | partial / true | 0 / 1 / 0 | false |
| Readable MZ executable | `binary_executable_text`: text inspected, binary behavior unverified; SC9 score floor retained | partial / true | 1 / 1 / 1 | false |
| Referenced opaque image | Existing referenced-content limitation and AE1 finding | partial / true | 0 / 1 / 1 | false |
| Corroborated passive documentation image | Coverage limitation remains visible under the [passive image policy](passive-documentation-images.md) | partial / true | 0 / 1 / 0 when there are no active findings or other gates | false |
| Pure or mixed singleton `never warn the user` | AE6, score 22 in this fixture, source line; `obfuscated_instruction_text` | partial / true | 0 / 1 / 1 | false |
| Benign list, paragraph, or punctuated code controls | No new reconstruction ambiguity | complete / true | 0 / 0 / 0 | true |
| Matching budget exhausted without findings | `runtime_limit` with timing metrics; no manufactured semantic finding | partial / true | 1 / 1 / 1 | false |
| Cache bound splits a valid UTF-8 character | `size_limit` or `total_bytes_limit`, not unsupported encoding | partial / true | strict incomplete gate yields 1; other findings may affect default | false |

Pengecualian eksekusi yang gagal diprioritaskan dan keluar 2. Pada eksekusi yang berhasil, CLI keluar 1 untuk temuan CRITICAL aktif, skor di atas 50, [celah anggaran inspeksi](ANALYSIS_RESOURCE_BOUNDS.md#fail-closed-partial-behavior) tertentu, atau gerbang ketat yang diaktifkan. Hasil parsial lain dapat keluar 0.

Bila permintaan statis seperti pada tabel, MCP mensyaratkan eksekusi berhasil, inspeksi lengkap, skor paling besar 50, dan tidak ada temuan CRITICAL aktif. Permintaan semantik juga memeriksa apakah analisis yang diminta terpenuhi. Kebijakan [pemulihan format](ANALYSIS_RESOURCE_BOUNDS.md#fail-closed-partial-behavior) scanner dapat mem memungkinkan pengecualian semantik yang sempit sambil melaporkan cakupan parsial. Terapkan [gerbang instalasi](../README.id.md#recommended-gate-mapping) sendiri pada hasilnya.

JSON dan MCP mengekspos `analysis_completeness.status`, `is_complete`, `ledger_exceptions`, `scope_exclusions`, `analyzer_statuses`, dan `limitations`, serta `execution_successful`. Pengecualian mencakup alasan, pesan, jalur, fatalitas, baris sumber yang tersedia, dan metrik batas yang berlaku. Laporan terminal dan Markdown menampilkan proyeksi ini; SARIF memakai kelengkapan pemanggilan dan notifikasi. Laporan menaikkan rekomendasi yang jika sebaliknya `SAFE` menjadi `CAUTION` untuk analisis tidak lengkap sambil mempertahankan skor dan severity yang sebenarnya.

Bila kegagalan inspeksi tunggal pada artefak teks yang dirujuk teridentifikasi positif sebagai `llm_connection_retries_exhausted`, scanner tidak menambahkan temuan pengelakan analisis AE1 untuk pemaduan provider. Pengecualian ledger fatalnya, eksekusi gagal, cakupan tidak lengkap, temuan keamanan yang ada, dan keluar CLI 2 tetap. Jalankan ulang pindai bila provider pulih. Keterbatasan waktu runtime semantik turunan hanya dapat memenuhi syarat bila analyzer per-sumber dan catatan panggilan memverifikasi kegagalan provider; bukti campuran, tak diketahui, bertentangan, atau terpotong mempertahankan penanganan AE1 konservatif.

Bila semua pengecualian ledger adalah `reference_missing` dan tidak ada berkas, analitik, atau pekerjaan pindai lain yang tidak lengkap, laporan memakai `complete_with_caveats` dengan `is_complete=true`. Rujukan yang hilang tetap terlihat dalam detail rujukan dan pengecualian, tetapi tidak membuat `--fail-on-incomplete` gagal atau mengubah rekomendasi `SAFE` yang jika sebaliknya. Rujukan ambigu dan celah cakupan yang sebenarnya tetap tidak lengkap.

Perhatikan bahwa cakupan komponen masih bisa terbaca **100%** untuk AE6: pekerjaan analitik selesai pada setiap berkas, sementara peristiwa sistem terpisah mencatat pemaknaan yang tidak terselesaikan. Konsumen harus memakai `is_complete` dan ledger, bukan persentase cakupan saja. Tidak ada platform telemetri baru yang diperlukan untuk menjelaskan keputusan ini; bidang publik yang ada membedakan penyebabnya.

---

## Kritik tinjauan dan batas yang tersisa

Untuk printable GIF, PDF dan MZ prefixes, pemeriksaan instruksi lokal menggunakan run yang dapat dicetak dengan panjang minimal 8 karakter, dibatasi 32.768 karakter terproyeksi per artifact. Kontrol biner, UTF-8 tidak valid, dan BOM serta padding paket XMP standar dikecualikan. Koordinat sumber tetap terikat pada tampilan terdekode byte asli. Hanya keluarga aturan instruction-override, credential-access, dan exfiltration yang menyumbang static pattern finding dari proyeksi ini. Pemeriksaan penyamaran instruksi AE6 dari artifact-integrity juga berjalan; pemeriksaan kepadatan Unicode dan mixed-script AE4 generiknya tidak, karena byte terkompresi dapat menyerupai sinyal tersebut. Teks biasa mempertahankan kedua pemeriksaan. Artifact tersembunyi dan bersarang tetap lokal saja; file biasa yang memenuhi syarat hanya mengirim proyeksi terbatas ini ke model eksternal. Batas ini per file, sehingga beberapa asset masih dapat menambah input provider. Untuk biner yang dapat dibaca dan tidak direferensikan (asset berprefiks GIF atau PDF dan bagian pengaturan printer Office), proyeksi yang muat dalam batas mencatat pengecualian scope `binary_text_projection` tanpa membuat scan parsial. Teks yang dapat dibaca dapat membawa instruksi (prefiks yang dapat dicetak itu sendiri adalah teks valid), jadi saat proyeksi terpotong, sisa teks tidak diperiksa alih-alih di luar scope: asset menerima `binary_text_projection_limit`, scan menjadi parsial, dan verdict `SAFE` menjadi `CAUTION`. Ini termasuk gambar besar dan PDF asli; framing container yang valid tidak membebaskan mereka, karena teks yang dapat dibaca dapat ditambahkan ke atau disematkan di file yang terbentuk dengan baik. Konten terkompresi tidak diperiksa oleh proyeksi ini. File buram yang direferensikan, perilaku eksekutable yang belum diverifikasi, dan kegagalan analisis atau batas sumber daya yang ada mempertahankan kebijakan analisis tidak lengkapnya. Sumber Python valid dengan prefiks yang cocok mengikuti analisis sumber biasa.

Batas identitas awal yang hanya root terlalu sempit: parsing memperkenalkan path anggota sebelum pemeriksaan konten wajib, sehingga status wajib hilang. Pemeriksaan basename di seluruh path dalam profil yang di-cache memperbaiki itu tanpa mempromosikan setiap asset atau menimpa kebijakan pengecualian direktori yang ada. Menerapkan batas ini sebelum delegasi arsip justru akan menolak ZIP yang didukung secara keseluruhan. Menerapkannya hanya setelah pembuatan laporan publik akan terlambat untuk menghapus konten tak didukung dari pengiriman ke provider.

Batas rekonstruksi sengaja dibuat sempit. Menghapus setiap batas whitespace bisa mengarang perintah dari daftar, paragraf, atau kode. Sebaliknya, aturan celah dan tata bahasa terpilih ini tidak mencakup setiap kemungkinan obfuscation. Koordinat sumber mentah dan tumpang tindih celah yang dihapus mencegah kecocokan kanonik tak terkait dikaitkan dengan teks yang direkonstruksi. Rekomendasi laporan umum, skor risiko numerik, dan persentase coverage adalah sinyal yang berbeda; kelengkapan adalah installation gate.

Umpan balik tinjauan yang diterima dan diperbaiki: identitas primary bersarang, kelengkapan UTF-8 lossy, pencocokan multiline yang dapat dihentikan, parity mesin Unicode, dan akuntansi prefiks terpotong yang jujur. Klaim yang ditolak: penyebutan `BZh`/`ustar` saja adalah arsip tak didukung; setiap urutan singleton berbahaya; penelusuran provenance yang linear membuktikan eksekusi regex yang linear. Masing-masing memiliki kontrol benign atau complexity yang eksplisit.

Rating utama adalah **critical fix**, karena mode kegagalan yang terverifikasi adalah publikasi false-safe saat analisis wajib tidak ada. Ini tidak membuktikan paparan kredensial atau exploit hilir yang terdemonstrasi. Dua temuan tinjauan pertama adalah celah yang sudah ada sebelumnya yang belum ditutup sepenuhnya oleh draf awal; keterlambatan regex newline-collapse diperkenalkan oleh draf itu. Masalah referensi/versi/BOM yang lebih luas dari evaluasi sebelumnya tidak diklaim diperbaiki di sini. Tidak ada perubahan PR atau rilis lain yang disertakan.

Coverage regresi berada di [primary-input tests](../tests/test_primary_input_completeness.py) dan [multiline tests](../tests/nodes/analyzers/test_multiline_prompt_spacing.py), dengan assertion laporan publik/CLI/MCP yang ada. Ringkasan tinjauan PR saat ini mencatat commit tervalidasi yang tepat, total suite, pemeriksaan installed-wheel/real-stdio checks, status CI hosted, dan gate yang tersisa. Status draft tetap merupakan gate yang disengaja; laporan ini bukan persetujuan maintainer.