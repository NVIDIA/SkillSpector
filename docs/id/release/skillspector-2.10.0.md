# SkillSpector v2.10.0

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../release/skillspector-2.10.0.md)

Released: 2026-08-26

## Ringkasan

SkillSpector 2.10.0 memperluas cakupan keamanan ke artefak tersembunyi, keterampilan yang dirujuk, paket keterampilan terstruktur, dan pemilihan model eksternal. Selain itu, analisis tidak lengkap menjadi lebih sulit disalahartikan sebagai hasil bersih, teks temuan LLM yang dapat dibaca lokal ditambahkan, dan tingkat keparahan tertinggi temuan yang dilaporkan diungkapkan untuk gerbang kebijakan ke bawah.

## Sorotan

- Menginspeksi file tersembunyi dan artefak bersarang yang kompatibel ZIP di bawah batas keamanan kumulatif, dengan temuan HIGH SC9 untuk eksekusi yang disembunyikan dan jalur virtual yang mempertahankan provenance.
- Menambahkan pemindaian referensi transitif opsional dengan traversal terbatas, provenance sumber, anggaran bersama, dan pelaporan kelengkapan fail-closed.
- Mengenali paket keterampilan terstruktur AISOP/AISP dan merender ringkasan alur kerja untuk laporan saja tanpa memengaruhi skor risiko.
- Menambahkan deteksi EA5 untuk pemilihan model atau penyedia eksternal, termasuk beralih akun CLI coding yang senyap dan pin model tingkat atas.
- Menambahkan `SKILLSPECTOR_OUTPUT_LANGUAGE` untuk teks temuan LLM yang dapat dibaca manusia dan `risk_assessment.max_issue_severity` untuk gerbang kebijakan yang dapat dibaca mesin.

## Ditambahkan

- Menambahkan inspeksi lokal terbatas untuk konten ZIP, DOCX, XLSX, dan PPTX yang tersembunyi dan bersarang tanpa mengekstrak atau mengeksekusi anggota.
- Menambahkan pemindaian transitif opsional untuk referensi keterampilan yang didukung dengan `--transitive`, beserta kontrol `--transitive-depth`, `--transitive-allow-prefix`, dan `--transitive-deny-prefix`.
- Menambahkan ringkasan keterampilan terstruktur untuk paket AISOP/AISP yang valid di keluaran terminal, Markdown, JSON, dan SARIF.
- Menambahkan penemuan analyzer secara dinamis dan memvalidasi input skor risiko terhadap daftar analyzer terdaftar.
- Menambahkan temuan statis EA5 untuk pemilihan model atau penyedia eksternal yang dapat ditindaklanjuti.
- Menambahkan instruksi bahasa keluaran yang dapat dikonfigurasi untuk analyzer penemuan, meta-analyzer, dan analisis keracunan tool MCP.
- Menambahkan `risk_assessment.max_issue_severity`, dengan `NONE` ketika tidak ada temuan aktif yang dilaporkan.

## Diubah

- Memindahkan `langgraph-cli[inmem]` dari instalasi dasar ke extra opsional `langgraph-dev`; extra `dev` tetap mencakupnya.
- Memperbarui model default NVIDIA Build ke model yang saat ini dilayani dan mendeklarasikan batas yang akurat untuk GLM-5.2.
- Menyesuaikan remediasi least-privilege LP1 sesuai jenis manifes yang dipindai.
- Memperbarui cabang pull-request yang memenuhi syarat secara otomatis setelah perubahan selesai di `main`.

## Diperbaiki

- Menandai analisis LLM yang diminta sebagai terdegradasi ketika setiap panggilan gagal atau penyedia yang dikonfigurasi tidak tersedia, menurunkan rekomendasi yang semestinya `SAFE` menjadi `CAUTION`.
- Melaporkan dan menetapkan baseline hanya temuan aktif yang benar-benar mendasari skor risiko.
- Menormalkan skor risiko multi-keterampilan yang diserialkan sebelum menghitung keluar kode agregat, dengan nilai yang malform jatuh aman ke nol.
- Mempertahankan temuan yang memenuhi syarat dari `SKILL.md` alih-alih menjadikannya contoh kode.
- Menganalisis `package.json` sebagai JSON untuk analisis rantai pasokan dan mengarahkan diagnostik CLI fatal ke stderr.
- Mendeteksi pengambilan lingkungan yang toleransi spasi dan semua bentuk pembaca `os.environ` yang didukung.
- Mengurangi false positif di sampel hook Git yang tidak aktif, boilerplate lisensi, izin alat wildcard, terminologi kredensial OAuth, direktori referensi, dan konten artefak non-teks.
- Memerlukan operasi yang terikat pada kata benda keyring atau keychain sebelum melaporkan PE3 dalam prosa Markdown dan teks, sambil mempertahankan temuan toko kredensial yang dapat ditindaklanjuti.
- Mempertahankan kontrak panggilan CLI penyedia kustom asli untuk pemindaian biasa sambil meneruskan batas waktu eksplisit ke penyedia yang digunakan jalur pemindaian yang terbatas.

## Keamanan

- Memperkuat batas sumber daya kumulatif, kelengkapan ledger inspeksi, provenance temuan, normalisasi Unicode, dan perilaku fail-closed di seluruh jalur pemindaian.
- Menjaga konten artefak tersembunyi dan bersarang lokal untuk analisis deterministik dan mengecualikannya dari prompt LLM.
- Mempertahankan temuan keamanan deterministik melalui filtrasi, penekanan, rekursif, transitif, MCP, dan jalur render laporan.
- Menampilkan eksekusi penyedia yang sebagian dan pemotongan traversal sehingga pemindaian dalam yang tidak lengkap tidak dapat tampak bersih secara senyap.

## Perubahan yang Membingkiri dan Migrasi

- Tidak ada perintah CLI, opsi, atau lapangan laporan yang dihapus.
- Pengguna LangGraph Studio yang hanya memasang paket dasar sebaiknya memasang `skillspector[langgraph-dev]`; `make install-dev` dan extra `dev` tetap mencakup alat ini.
- Penyedia CLI kustom mempertahankan kontrak asli `complete(prompt, *, model, max_output_tokens)` untuk pemindaian biasa. Penyedia yang digunakan jalur baru yang membatasi waktu dapat menerima `timeout` sebagai kata kunci opsional.

## Kedaluwarsa

- None.

## Validasi

- `uv lock --check` — lulus.
- `.venv/bin/pytest -q tests/unit/test_llm_utils.py tests/unit/test_create_github_release.py tests/unit/test_github_release_workflow.py tests/unit/test_wheel_contents.py` — 54 lulus.
- `.venv/bin/pytest -m 'not integration and not provider' --cov=src/skillspector --cov-report=term --cov-report=xml tests/` — 2,937 lulus, 13 dilewati, 38 tidak dipilih, dan 4 kegagalan yang diharapkan.
- `.venv/bin/ruff check src/ tests/ scripts/` — lulus.
- `.venv/bin/ruff format --check src/ tests/ scripts/` — 196 file sudah terformat.
- Membangun `skillspector-2.10.0-py3-none-any.whl` dan `skillspector-2.10.0.tar.gz`; `twine check` lulus untuk kedua distribusi.
- `skillspector --version` — melaporkan `SkillSpector v2.10.0`.
- Dry run helper rilis GitHub menyelesaikan tag `v2.10.0` dan catatan rilis versi yang cocok.
- `git diff --check` — lulus.

## Keterbatasan yang Diketahui

- Pemindaian transitif tetap opsional dan dibatasi pada jenis sumber yang didukung oleh handler input yang aman; ini bukan web crawler tujuan umum dan tidak diaktifkan untuk pemindaian MCP.
- Inspeksi bersarang dibatasi pada kontainer yang kompatibel ZIP, menerapkan batas kumulatif tetap, dan tidak merender, menginstal, atau mengeksekusi konten bersarang.
- `SKILLSPECTOR_OUTPUT_LANGUAGE` hanya memengaruhi teks temuan LLM yang dapat dibaca manusia; temuan deterministik dan nilai skema yang dapat dibaca mesin tetap tidak berubah.
- Penyedia CLI kustom lama yang tidak menerima `timeout` tetap kompatibel dengan pemindaian biasa tetapi tidak dapat berpartisipasi dalam jalur baru yang memerlukan tenggat penyedia eksplisit sampai menambahkan kata kunci opsional tersebut.

## Referensi

- [GitHub PR #74](https://github.com/NVIDIA/SkillSpector/pull/74)
- [GitHub PR #211](https://github.com/NVIDIA/SkillSpector/pull/211)
- [GitHub PR #225](https://github.com/NVIDIA/SkillSpector/pull/225)
- [GitHub PR #237](https://github.com/NVIDIA/SkillSpector/pull/237)
- [GitHub PR #291](https://github.com/NVIDIA/SkillSpector/pull/291)
- [GitHub PR #323](https://github.com/NVIDIA/SkillSpector/pull/323)
- [GitHub PR #328](https://github.com/NVIDIA/SkillSpector/pull/328)
- [GitHub commit 1d379dc](https://github.com/NVIDIA/SkillSpector/commit/1d379dca7f8e83f3785aef4954d53c56908d2ad0)
- [GitHub PR #362](https://github.com/NVIDIA/SkillSpector/pull/362)
- [GitHub PR #368](https://github.com/NVIDIA/SkillSpector/pull/368)
- [GitHub PR #375](https://github.com/NVIDIA/SkillSpector/pull/375)
- [GitHub PR #376](https://github.com/NVIDIA/SkillSpector/pull/376)
- [GitHub PR #381](https://github.com/NVIDIA/SkillSpector/pull/381)
- [GitHub PR #382](https://github.com/NVIDIA/SkillSpector/pull/382)
- [GitHub PR #390](https://github.com/NVIDIA/SkillSpector/pull/390)
- [GitHub PR #391](https://github.com/NVIDIA/SkillSpector/pull/391)
- [GitHub PR #393](https://github.com/NVIDIA/SkillSpector/pull/393)
- [GitHub PR #398](https://github.com/NVIDIA/SkillSpector/pull/398)
- [GitHub PR #402](https://github.com/NVIDIA/SkillSpector/pull/402)
- [GitHub PR #412](https://github.com/NVIDIA/SkillSpector/pull/412)
- [GitHub PR #415](https://github.com/NVIDIA/SkillSpector/pull/415)
- [GitHub PR #417](https://github.com/NVIDIA/SkillSpector/pull/417)
- [GitHub PR #422](https://github.com/NVIDIA/SkillSpector/pull/422)
- [GitHub PR #424](https://github.com/NVIDIA/SkillSpector/pull/424)
- [GitHub PR #425](https://github.com/NVIDIA/SkillSpector/pull/425)
- [GitHub PR #426](https://github.com/NVIDIA/SkillSpector/pull/426)
- [GitHub commit 550b9f0](https://github.com/NVIDIA/SkillSpector/commit/550b9f00ad1635f9b5066ac2b1c4cf399a631cfb)