# SkillSpector

**Pemindai keamanan untuk skill agen AI.** Deteksi kerentanan, pola berbahaya, dan risiko keamanan sebelum memasang skill agen.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue)](LICENSE)
[![PyPI: skillspector](https://img.shields.io/badge/PyPI-skillspector-orange)](https://pypi.org/project/skillspector/)
[![Security: Report a Vulnerability](https://img.shields.io/badge/Security-Report%20a%20Vulnerability-red)](SECURITY.md)
[![Docs: Scanning Guide](https://img.shields.io/badge/Docs-Scanning%20Guide-brightgreen)](https://docs.nvidia.com/skills/scanning-agent-skills)
[![Paper: arXiv 2612.38115](https://img.shields.io/badge/Paper-arXiv%3A2612.38115-B31B1B?logo=arxiv&logoColor=white)](https://arxiv.org/abs/2612.38115)
[![Python: 3.12–3.15](https://img.shields.io/badge/Python-3.12%E2%80%933.15-8250DF)](#python-installation-notes)

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](README.md)

## Ringkasan

Skill agen AI (dipakai Claude Code, Codex CLI, Gemini CLI, dan sejenisnya) dijalankan dengan kepercayaan implisit dan pengecekan yang minimal. Pada subset data riset berisi 31.132 skill, **26,1% skill mengandung kerentanan** dan **5,2% menunjukkan niat berbahaya yang probable**.

SkillSpector membantu menjawab pertanyaan: **"Apakah skill ini aman untuk dipasang?"**

SkillSpector merupakan bagian dari [pipeline NVIDIA Verified Skills](https://docs.nvidia.com/skills/) yang memindai, mengevaluasi, dan menandai skill agen sebelum publikasi. Skill yang lolos dipublikasikan ke [katalog skill NVIDIA](https://github.com/NVIDIA/skills).

## Dokumentasi

- **[Memindai skill agen sebelum pemasangan](https://docs.nvidia.com/skills/scanning-agent-skills)** — Panduan host: kapan memindai, cara membaca laporan, dan cara mengatur gerbang pemasangan.
- **[Panduan pengembangan](docs/DEVELOPMENT.md)** — Arsitektur, susunan paket, dan cara memperluas pipeline analis.
- **[Kebijakan keamanan](SECURITY.md)** — Laporkan kecurigaan kerentanan secara pribadi ke NVIDIA PSIRT.
- **[Kode Etik](CODE_OF_CONDUCT.md)** — Standar komunitas dan pelaporan perilaku secara pribadi.
- **[Batas sumber analisis](docs/ANALYSIS_RESOURCE_BOUNDS.md)** — Batas bundle, parser, artefak bersarang, ledger, dan temuan dengan mode gagal-tertutup.
- **[Ekstensi Pi](docs/PI_EXTENSION.md)** — Pasang SkillSpector sebagai alat Pi untuk memindai skill dari dalam sesi agen.
- **[Ekstensi OpenCode](docs/OPENCODE_EXTENSION.md)** — Pasang SkillSpector sebagai alat OpenCode dan perintah `/skillspector` untuk memindai skill dari dalam sesi agen.
- **[Panduan dasar analis LLM](docs/LLM_ANALYZER_BASE_GUIDE.md)** — Cara membangun simpul analis berbasis LLM di atas `LLMAnalyzerBase`.
- **[Pengalihan sumber dependensi](docs/DEPENDENCY_SOURCE_REDIRECTION.md)** — Bagaimana temuan SC10 menandai skill yang mengubah tempat paketnya diambil.
- **[Pencarian kerentanan hidup (SC4)](docs/SC4-osv-live-vulnerability-lookups.md)** — Bagaimana SC4 memeriksa dependensi terhadap OSV.dev.
- **[Pemindaian dataset evaluasi](docs/EVAL_DATASETS.md)** — File dataset evaluasi mana yang dilewati analisis pola statis.
- **[Analisis hak istimewa MCP (LP1–LP4)](docs/B.3.1-mcp-least-privilege.md)** dan **[deteksi keracunan alat MCP (TP1–TP4)](docs/B.3.2-mcp-tool-poisoning.md)** — Catatan desain untuk analis MCP.

## Fitur

- **Input banyak format**: memindai repositori Git, URL, file zip, direktori, atau file tunggal
- **71 pola kerentanan** across 17 kategori: injeksi prompt, eksfiltrasi data, eskalasi hak istimewa, rantai pasok, agensi berlebihan, penanganan keluaran, kebocoran prompt sistem, keracunan memori, penyalahgunaan alat, agent berbahaya, anti-penolakan, abusif pemicu, kode berbahaya (AST), pelacakan taint, tanda tangan YARA, hak istimewa terendah MCP, dan keracunan alat MCP
- **Dua tahap analisis**: analisis statis cepat + evaluasi semantik LLM opsional
- **Pencarian kerentanan hidup**: SC4 mengonsultasikan [OSV.dev](https://osv.dev) untuk data CVE real-time dengan snapshot lokal opsional dan fallback bawaan
- **Banyak format keluaran**: laporan Terminal, JSON, Markdown, dan SARIF
- **Skor risiko**: skor 0–100 dengan label tingkat keparahan dan rekomendasi yang jelas
- **Batasan / penekanan temuan palsu**: terima temuan yang diketahui lewat baseline aturan glob atau sidik jari agar pemindaian ulang hanya menampilkan *masalah baru* ([docs](docs/SUPPRESSION.md))

## Memulai cepat

### Instalasi

> **Pemberitahuan perangkat lunak open source:** Proyek ini akan mengunduh dan menginstal proyek-proyek perangkat lunak open source pihak ketiga lain. Tinjau syarat lisensi proyek-proyek open source tersebut sebelum digunakan.

Gunakan **Python 3.12 atau 3.13** untuk instalasi dengan roda YARA siap-buat pada platform yang didukung. Contoh di bawah memilih 3.13 secara eksplisit. Lihat [Catatan instalasi Python](#python-installation-notes) untuk interpretor yang lebih baru.

#### Rilis stabil dari PyPI

Instal paket [SkillSpector](https://pypi.org/project/skillspector/) yang sudah diterbitkan.

```bash
uv tool install --python 3.13 skillspector
skillspector --version
```

Jika kamu punya lebih dari satu instalasi, bandingkan `command -v skillspector` dengan launcher yang dicantumkan `uv tool list --show-paths`.

Untuk menginstal rilis tertentu, gunakan `'skillspector==<version>'` pada perintah instalasi dan ganti `<version>` dengan nomor rilis. Jalankan `uv tool upgrade skillspector` untuk instalasi uv tanpa ikatan, atau instal versi baru secara eksplisit untuk mengubah ikatan. Jika memakai pip, jalankan `python -m pip install --upgrade skillspector` di lingkungan virtual aktifmu.

#### Tambahkan MCP ke sebuah rilis

Untuk instalasi baru dengan MCP, pasang extra `mcp` dari PyPI.

```bash
uv tool install --python 3.13 'skillspector[mcp]'
skillspector --version
```

Untuk pip, jalankan `python -m pip install 'skillspector[mcp]'` di lingkungan virtual aktif. Untuk instalasi pipx yang sudah ada, gunakan `pipx install --force 'skillspector[mcp]'`.

Untuk menambahkan MCP ke instalasi PyPI yang ada dan mempertahankan rilisnya, pakai installer yang sama dan ganti `'skillspector[mcp]'` dengan `'skillspector[mcp]==<version>'`. Ambil nomor rilis dari output `skillspector --version` instalasi itu. Untuk menaikkan instalasi uv yang terikat dengan MCP, jalankan ulang perintah dengan nomor rilis baru. Konfigurasi [klien MCP](#mcp-server) memakai launcher dari instalasi tersebut.

#### Instal revisi Git untuk pengembangan

Ganti `<commit-sha>` dengan SHA commit penuh untuk build yang ingin kamu pakai. Jika SkillSpector sudah terpasang dengan uv, ini mengubah instalasi itu ke revisi Git yang dipilih.

```bash
uv tool install --python 3.13 'skillspector @ git+https://github.com/NVIDIA/SkillSpector.git@<commit-sha>'
```

Untuk menambahkan MCP ke instalasi Git, ganti `skillspector @` dengan `skillspector[mcp] @` dan pertahankan SHA commit yang sama.

Catat commit di samping `skillspector --version`. Beberapa revisi Git bisa melaporkan versi paket yang sama. Di lingkungan alat, distribusi yang terpasang ([`direct_url.json`](https://packaging.python.org/en/latest/specifications/direct-url-data-structure/)) mencatat revisi Git di bawah `vcs_info.commit_id`.

Untuk checkout sumber, buat dan aktifkan virtual environment sebelum menjalankan `make`. Makefile memakai `uv` jika tersedia dan fallback ke `pip`.

```bash
# Kloning repositori
git clone https://github.com/NVIDIA/skillspector.git
cd skillspector

# Buat dan aktifkan virtual environment
uv venv --python 3.13 .venv && source .venv/bin/activate

# Instal untuk produksi
make install
```

Untuk berkontribusi, baca [CONTRIBUTING.md](CONTRIBUTING.md) dan ikuti [pengaturan pengembangan](#setup) untuk lingkungan Python dan dependensi.

### Catatan instalasi Python

Paket mendeklarasikan Python `>=3.12,<3.16` di [pyproject.toml](pyproject.toml). Rentang itu tidak menjamin roda siap-buat untuk setiap dependensi dan platform. [yara-python 4.5.4 di PyPI](https://pypi.org/project/yara-python/4.5.4/#files) menyediakan roda CPython 3.12/3.13, tetapi tidak ada roda CPython 3.14/3.15. Menginstalnya di interpretor yang lebih baru membutuhkan proses build sumber asli dengan toolchain C dan header pengembangan Python. Build semacam itu bisa gagal dengan header OpenSSL 4; [issue #1008](https://github.com/NVIDIA/SkillSpector/issues/1008) mencatat masalah instalasi dan ketersediaan roda upstream.

Jika instalasi gagal saat meng-compile YARA, pilih Python 3.12 atau 3.13 secara eksplisit memakai perintah di atas. Untuk instalasi CLI-only baru dengan `pipx`, pasang dulu Python 3.13 dan buat `python3.13` tersedia di PATH, lalu jalankan:

```bash
pipx install --python python3.13 skillspector
```

[Pembaruan build roda upstream](https://github.com/VirusTotal/yara-python/pull/281) terpisah dari menerbitkan rilis baru ke PyPI. Periksa berkas yang diterbitkan sebelum memilih interpretor yang lebih baru; build sumber mungkin masih diperlukan.

### Windows Application Control (WDAC)

Pada endpoint Windows yang dikelola oleh Windows Application Control, SkillSpector tidak bisa memulai pemindaian ketika kebijakan memblokir modul native yang tidak bertanda. Pemindai bergantung pada ekstensi yang dikompilasi (khususnya `ormsgpack`, yang masuk secara transitif melalui `langgraph-checkpoint`, dan `yara-python`, dependensi langsung); ketika WDAC memblokir salah satu berkas `.pyd` mereka saat impor, semua pemindaian gagal. SkillSpector berhenti cepat dengan diagnostik yang menyebutkan modul yang diblokir, bukan menjalankan pemindaian yang tidak bisa selesai.

Bekerja sama sampai roda bertanda tersedia (dilacak di [NVIDIA/SkillSpector#1166](https://github.com/NVIDIA/SkillSpector/issues/1166)):

- Jalankan SkillSpector di WSL atau gambar Docker yang disediakan (lihat [Docker](#docker-no-python-required)).
- Minta administrator menambahkan direktori instalasi SkillSpector (atau roda `ormsgpack` dan `yara-python`) ke daftar izinkan pada kebijakan WDAC.

### Pilih mode pemindaian

- **Analisis statis** dijalankan dengan `--no-llm` di CLI atau `use_llm=false` di MCP. Mulai dari sini untuk memindai tanpa kredensial model.
- **Analisis statis dan semantik** diminta secara default. Konfigurasi [penyedia LLM](#llm-analysis) lebih dulu. Analis semantik mengirim isi berkas yang lolos kriteria ke model yang dipilih.

Pemindaian statis tetap bisa mengirim nama dan versi dependensi ke OSV.dev. Lihat [model kepercayaan](#trust-model-and-data-egress) dan [setup OSV offline](#offline-osv-snapshots) sebelum memindai input yang sensitif.

### Docker (tanpa Python)

Jalankan SkillSpector tanpa menginstal Python dengan membangunnya lokal dari [Dockerfile](Dockerfile) yang disertakan. Gambar berbasis gambar resmi Docker Python `3.12-slim-bookworm`.

**Bangun gambarnya:**

```bash
make docker-build
# atau: docker build -t skillspector .
```

**Pemindaian direktori lokal** dengan men-mount skill secara read-only di `/scan`. Gambar berjalan sebagai pengguna non-privat secara default.

```bash
docker run --rm -v "$PWD/my-skill:/scan:ro" skillspector scan /scan --no-llm
```

**Pemindaian dengan analisis LLM** dengan meneruskan kredensial lewat berkas `.env` lokal:

```bash
cat > .env <<'EOF'
SKILLSPECTOR_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
EOF
```

```bash
docker run --rm \
  -v "$PWD/my-skill:/scan:ro" \
  --env-file .env \
  skillspector scan /scan
```

Atau lewati kredensial langsung dari lingkungan shell:

```bash
docker run --rm \
  -v "$PWD/my-skill:/scan:ro" \
  -e SKILLSPECTOR_PROVIDER=anthropic \
  -e ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" \
  skillspector scan /scan
```

**Tulis laporan ke filesystem host** dengan men-mount direktori keluaran terpisah dan memakai UID host-mu:

```bash
mkdir -p reports
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/my-skill:/scan:ro" \
  -v "$PWD/reports:/reports" \
  skillspector scan /scan --no-llm --format json --output /reports/report.json
```

**Alternatif opsional** untuk pemindaian statis berulang:

```bash
alias skillspector-docker='docker run --rm -v "$PWD:/scan:ro" skillspector'
skillspector-docker scan ./my-skill/ --no-llm
```

### Penggunaan dasar

Coba pemindaian statis di direktori scratch baru. Contoh ini menulis skill yang tidak berbahaya dan memindainya tanpa kredensial model.

```bash
mkdir my-skill && cat > my-skill/SKILL.md <<'EOF'
---
name: my-skill
description: Format daftar periksa singkat.
---
# Format daftar periksa

Ubah daftar tugas menjadi daftar periksa Markdown.
EOF

skillspector scan ./my-skill/ --no-llm
```

Laporan menunjukkan rekomendasi risiko, temuan, dan kelengkapan analisis. Gunakan [gerbang pemasangan](#recommended-gate-mapping) ketika alat lain perlu bertindak atas hasilnya.

Kamu bisa memindai berkas contoh itu sendirian. Untuk repositori atau arsip, ganti dengan URL atau jalur targetmu.

```bash
# Pindai satu berkas SKILL.md
skillspector scan ./my-skill/SKILL.md --no-llm

# Pindai repositori Git
skillspector scan https://github.com/user/my-skill --no-llm

# Pindai berkas zip
skillspector scan ./my-skill.zip --no-llm
```

Untuk analisis semantik, konfigurasi [penyedia](#llm-analysis) dan pindai tanpa `--no-llm`. Misalnya, dengan `OPENAI_API_KEY` yang dikonfigurasi untuk OpenAI, jalankan `SKILLSPECTOR_PROVIDER=openai skillspector scan ./my-skill/`.

Jika penyedia atau model tidak tersedia, periksa pemilihan penyedia, model, kredensial, dan diagnostik yang dilaporkan. Perbaiki konfigurasinya dan jalankan ulang bila perlu analisis semantik. Jika analisis statis memenuhi kebijakanmu, minta secara eksplisit dengan `--no-llm`.

#### Batas ukuran

SkillSpector menerapkan dua batas independen pada input jarak jauh dan arsip untuk membatasi dampak unduhan berukuran besar dan zip bomb:

- **Batas per-ingest**: `INGEST_MAX_BYTES` (100 MiB) — diterapkan pada unduhan URL yang dialirkan, total ukuran tak terkompresi arsip zip, dan penggunaan disk setelah kloning repositori Git.
- **Batas anggota zip**: `INGEST_MAX_ZIP_MEMBERS` (10.000) — membatasi jumlah entri dalam satu zip.

Perhatikan bahwa batas analisis per berkas 1 MB (`MAX_FILE_BYTES`) adalah batas terpisah dan lebih rendah: membatasi berapa banyak yang dianalisis tiap analis dari sebuah direktori yang sudah di-ingest. Batas ingest di atas membatasi berapa banyak isi yang bisa masuk ke disk sejak awal. Pelanggaran salah satu batas ingest gagal tertutup dengan `IngestLimitExceededError`.

### Format keluaran

```bash
# Keluaran Terminal (default) - diformat rapuh
skillspector scan ./my-skill/ --no-llm

# Keluaran JSON - bisa dibaca mesin
skillspector scan ./my-skill/ --no-llm --format json --output report.json

# Keluaran Markdown - untuk dokumentasi
skillspector scan ./my-skill/ --no-llm --format markdown --output report.md

# Keluaran SARIF - untuk integrasi CI/CD dan tooling IDE
skillspector scan ./my-skill/ --no-llm --format sarif --output report.sarif
```

Gunakan opsi `--report FORMAT=PATH` yang berulang untuk menulis laporan berkas tambahan dari hasil pemindaian yang sama. `--format` dan `--output` tetap memilih laporan utama (stdout bila `--output` dihilangkan). Tiap tujuan harus berbeda; laporan tambahan tidak mendukung `PATH=-`.

```bash
skillspector scan ./my-skill/ --no-llm --format json --output report.json \
  --report markdown=report.md --report sarif=report.sarif
skillspector scan ./my-skills/ --recursive --no-llm \
  --report json=collection.json --report markdown=collection.md
python -m contrib.batch_scan.batch_scan ./my-skills/ --no-llm \
  --report json=batch.json --report markdown=batch.md
```

Laporan batch mendukung Terminal, JSON, dan Markdown; pemindaian registry tetap JSON-only. Keluaran tambahan tidak menjalankan analis ulang atau mengubah batas pemindaian.

### Pemindaian koleksi rekursif

Gunakan `--recursive` untuk memindai direktori anak langsung dari koleksi lokal sebagai skill yang independen. Anak bisa berisi `SKILL.md`, `skill.md`, atau bundle AISOP/AISP yang didukung, seperti `.aisop/workflow.aisop.json`.

Jika akar pemindaian sendiri berisi `SKILL.md` atau `skill.md`, SkillSpector memindai akar itu sebagai satu skill. Untuk memindai anak secara independen, arahkan perintah ke akar koleksi tanpa manifest skill Markdown. Keluaran rekursif menggabungkan hasil anak dalam satu laporan.

Batas agregat default adalah **32 skill**. Untuk menaikkan atau menurunkannya:

```bash
skillspector scan ./my-skills/ --recursive --max-skills 100 --no-llm --format json
```

`--max-skills` menuntut koleksi rekursif lokal dan bilangan bulat positif; `0` tidak berarti tanpa batas. Anggaran penemuan, byte, catatan temuan, waktu, dan ukuran laporan tetap berlaku, sehingga menaikkan jumlah tidak menjamin cakupan lengkap. Saat batas jumlah tercapai, CLI menyebut batas itu dan menyarankan menyesuaikannya atau memindai sub-skill secara terpisah. Laporan agregat mencatat jumlah dan alasan penghilangan, dan cakupan tetap tidak lengkap. Gunakan `--fail-on-incomplete` di CI untuk gagal pada cakupan tidak lengkap.

### Pemindaian batch

Memindai seluruh direktori skill secara paralel dari `contrib/batch_scan/`:

```bash
python -m contrib.batch_scan.batch_scan ./my-skills/ --no-llm
python -m contrib.batch_scan.batch_scan ./my-skills/ --workers 20 -f json -o report.json
python -m contrib.batch_scan.batch_scan ./tests/fixtures/ -f terminal --workers 20
```

Mendeteksi multibahasa (zh/ja/ko) dan keluaran Terminal/JSON/Markdown.

Untuk pemindaian LLM dengan konkurensi lebih tinggi, konfigurasi banyak kunci API mengikuti [`.env.example`](contrib/batch_scan/.env.example) — kumpulan itu meningkatkan throughput dan ketahanan, asalkan kunci tidak berbagi batas laporan tingkat akun.

Lihat [panduan contrib](contrib/batch_scan/docs/) untuk detail.

Untuk perbaikan penyedia batch, mulailah dengan issue yang menjelaskan backend dan perilaku yang diharapkan. Ikuti [CONTRIBUTING.md](CONTRIBUTING.md) untuk alur kontribusi dan tanda tangan DCO, dan gunakan [panduan kontributor batch](contrib/batch_scan/CONTRIBUTING.md) untuk tes modul.

### Membandingkan snapshot registry MCP

Pemindaian bernama hanya mengambil versi terbitkan server itu dari registry resmi, lalu memilih entri yang ditandai sebagai terbaru. Jika tidak ada yang ditandai terbaru, semua versi yang cocok dievaluasi. Nama server tetap sumber laporannya:

```bash
skillspector scan 'ac.inference.sh/mcp' --mcp-registry --format json --output current.json
```

Pakai `https://registry.modelcontextprotocol.io/v0.1/servers` sebagai input untuk memindai katalog penuh. Pencarian bernama juga memakai API stabil ini. URL legacy yang tepat `https://registry.modelcontextprotocol.io/v0/servers` masih didukung. URL lain, termasuk yang memakai query atau fragment, ditolak. Tampilan registry lokal didukung sebagai JSON UTF-8, dengan atau tanpa penanda urutan byte UTF-8 (BOM) di awal. Encoding yang sama diterima untuk laporan registry yang disimpan yang dipakai dengan `--mcp-registry-compare`.

Mulai dengan tangkapan payload registry mentah (`registry-before.json` dan `registry-after.json`). Simpan laporan pemindaian sebagai `previous.json`, lalu bandingkan pemindaian nanti terhadap laporan lokal hasil itu:

```bash
skillspector scan registry-before.json --mcp-registry --format json --output previous.json
skillspector scan registry-after.json --mcp-registry --format json \
  --mcp-registry-compare previous.json --output compared.json
```

Objek `comparison` opsional mencantumkan identitas server yang ditambah dan dihapus, bidang yang dinormalkan yang berubah beserta nilai sebelumnya dan sesudahnya, dan `unchanged_count`. Identitas adalah nama dan versi server, sehingga versi baru muncul sebagai penambahan dan versi lama sebagai penghapusan bila tidak ada di pemindaian baru. Sumber pengambilan dan stempel waktu pemindaian dikeluarkan dari perbandingan. `unmodeled_changes` mencantumkan catatan identitas sama yang hash rekaman mentahnya berubah sementara bidang dinormalkanannya cocok; itu tidak dihitung sebagai tidak berubah. Ini bisa menandai perubahan pada bidang di luar model snapshot, atau penambahan urutan pada rekaman mentah. Hanya urutan paket dan jarak jauh bukan perubahan bidang dinormalkan. Entri dalam `changed` juga bisa memuat perubahan di luar model snapshot; periksa rekaman mentah untuk melihat perubahan itu.

Bandikan laporan dengan cakupan pemilihan yang sama: server yang tidak ada di input saat ini dilaporkan sebagai dihapus, yang tidak membuktikan itu dihapus dari registry.

Berkas perbandingan harus laporan lokal hasil mode registry ini dengan snapshot dinormalkan yang valid. Identitas server malformasi, berukuran berlebih, atau duplikat ditolak. Opsi ini menuntut `--mcp-registry` dan terpisah dari `--baseline` penekanan temuan: tidak pernah menekan temuan atau mengubah skor risiko, dan tidak mengambil atau menjalankan endpoint server yang dicantumkan.

Mode registry menolak kontrol khusus skill seperti `--use-shipped-baseline`, `--transitive`, `--transitive-depth`, `--transitive-allow-prefix`, dan `--transitive-deny-prefix` dengan kode keluar 2, termasuk kedalaman default yang dikirim secara eksplisit (`--transitive-depth 1`). Lebih baik menghilangkan opsi itu untuk pemindaian registry.

### Menekan temuan palsu (baseline)

Bijak temuan yang diketahui/diterima agar skor risiko hanya mencerminkan masalah yang belum triase dan pemindaian ulang hanya menampilkan temuan *baru*. Lihat [panduan penekanan](docs/SUPPRESSION.md) untuk referensi lengkap.

```bash
# Terima semua temuan saat ini ke baseline (jalankan sekali), lalu commit-nya.
skillspector baseline ./my-skill/ -o .skillspector-baseline.yaml

# Pindai terhadap baseline — hanya temuan BARU yang dilaporkan dan dinilai.
skillspector scan ./my-skill/ --baseline .skillspector-baseline.yaml

# Tinjau apa yang ditekan (tetapi tetap di luar skor).
skillspector scan ./my-skill/ --baseline .skillspector-baseline.yaml --show-suppressed
```

Baseline juga bisa memakai aturan glob yang tahan drift (berdasarkan ID aturan, jalur berkas, atau pesan) — lihat [`.skillspector-baseline.example.yaml`](.skillspector-baseline.example.yaml). Baseline sidik jari eksak terikat bukti: mengubah sumber yang dipindai atau versi SkillSpector menjaga temuan aktif sampai ditinjau ulang. Saat baseline terpilih atau keluaran baseline disimpan di dalam direktori skill, SkillSpector mengeluarkan berkas persis itu dari analisis isi agar teks penekanannya tidak bisa membuat temuan atau masuk ke sidik jari yang dihasilkan; berkas saudara tetap dalam cakupan pemindaian normal.

### Lingkup pemindaian eksplisit

Untuk direktori lokal yang berisi satu `SKILL.md` atau `skill.md`, ulangi `--exclude` untuk mengeluarkan berkas terpilih sebelum analisis isi:

```bash
skillspector scan ./my-skill --exclude 'tests/*' --exclude 'fixtures/*.json'
```

Pola glob case-sensitive yang dicocokkan terhadap jalur POSIX relatif seluruhnya; `*` juga cocok dengan `/`. Kutip pola agar shell-mu tidak mengembangkannya. Ini opsi pemanggil eksplisit, bukan file lewati yang dikendalikan penulis. Pola yang cocok dengan salah satu nama manifest (`SKILL.md` atau `skill.md`) ditolak, begitu juga input rekursif, multi-skill, transitif, registry, dan bukan direktori. Pola tanpa kecocokan tetap dicatat dalam laporan.

Berkas yang sudah di luar inventaris pemindaian, seperti dependensi yang dikecualikan kebijakan, tetap menangani kebijakan yang ada dan tidak dihitung sebagai pengecualian pemanggil. Berkas inventaris yang dikecualikan secara eksplisit tetap di penyebut cakupan sebagai sama sekali tidak diperiksa. Laporan mencantumkan pola yang diterapkan, jumlah yang dikecualikan, dan jalur yang dilewati satu per satu; setiap pengecualian yang cocok membuat cakupan sebagian dan mencegah rekomendasi `SAFE`. Gunakan `--fail-on-incomplete` bila cakupan parsial seharusnya gagal di CI. Pengecualian ini tidak menekan temuan di berkas yang ikut atau menimpa batas keamanan yang ada.

### Analisis LLM

Untuk hasil terbaik, konfigurasi endpoint LLM kompatibel OpenAI untuk analisis semantik. Pilih penyedia dengan `SKILLSPECTOR_PROVIDER`; penyedia terhosted menyertakan model default bawaan, sementara penyedia CLI jatuh ke model default runtime lokal kecuali `SKILLSPECTOR_MODEL` disetel. SkillSpector juga bekerja terhadap server lokal kompatibel OpenAI (Ollama, vLLM, llama.cpp) dan gerbang inferensi yang dikelola.

| Penyedia (`SKILLSPECTOR_PROVIDER`) | Variabel kredensial | Endpoint | Model default |
| ---------- | ---- | ---- | ---- |
| `openai` | `OPENAI_API_KEY` (+ opsional `OPENAI_BASE_URL`) | api.openai.com (atau URL kompatibel OpenAI mana pun) | `gpt-6.1-sol` |
| `anthropic` | `ANTHROPIC_API_KEY` | api.anthropic.com | `claude-opus-5-5` (`meta_analyzer`: `claude-sonnet-5-5`) |
| `anthropic_proxy` | `ANTHROPIC_PROXY_API_KEY` + `ANTHROPIC_PROXY_ENDPOINT_URL` | Proxy raw-predict bergaya Vertex mana pun | `claude-sonnet-4-6` |
| `minimax` | `MINIMAX_API_KEY` (+ opsional `MINIMAX_REGION`) | Endpoint global atau regional China | `MiniMax-M3.1-Flash` |
| `bedrock` | `AWS_PROFILE` (opsional) + `AWS_REGION` — SigV4 via boto3 | AWS Bedrock Runtime | `us.anthropic.claude-sonnet-4-6` |
| `nv_build` | `NVIDIA_INFERENCE_KEY` | build.nvidia.com | `z-ai/glm-5.3-flash` |
| `gemini` | `GOOGLE_CLOUD_PROJECT` (+ opsional `GOOGLE_CLOUD_LOCATION`) via ADC | Endpoint Gemini kompatibel OpenAI di Google Cloud | `gemini-3.8-flash` |
| `ollama` | _(tidak ada)_ | `OLLAMA_BASE_URL` (default `http://localhost:11434/v1`) | `llama3.1:8b` |
| `azure_openai` | `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_ENDPOINT` | Azure OpenAI Service | `gpt-4o` (deployment menyesuaikan label model) |
| `openai_compatible` | `SKILLSPECTOR_COMPAT_API_KEY` + `SKILLSPECTOR_COMPAT_BASE_URL` | Endpoint kompatibel OpenAI mana pun | `llama-3.1-70b-versatile` |
| `claude_cli` | _(tidak ada — memakai autentikasi CLI lokal)_ | biner `claude` lokal | fallback runtime Claude lokal, atau `SKILLSPECTOR_MODEL` |
| `codex_cli` | Dinonaktifkan | Terdaftar untuk kompatibilitas; sandbox baca-only-nya membaca berkas host | Gunakan penyedia API HTTP atau penyedia CLI lain yang didukung |
| `gemini_cli` | _(tidak ada — memakai autentikasi CLI lokal)_ | biner `gemini` lokal | fallback runtime Gemini lokal, atau `SKILLSPECTOR_MODEL` |
| `opencode_cli` | _(tidak ada — memakai autentikasi CLI lokal)_ | biner `opencode` (terverifikasi 1.18.31–1.18.35, 1.19.0–1.19.4) | fallback runtime OpenCode lokal, atau `SKILLSPECTOR_MODEL` |

Untuk gerbang `openai_compatible` yang butuh header HTTP tambahan, set `SKILLSPECTOR_COMPAT_HEADERS='{"X-Tenant-ID":"my-tenant","X-API-Key":"gateway-key"}'`. Itu harus objek JSON dengan kunci dan nilai string, dan berlaku untuk permintaan sync maupun async. Nilai tidak disetel atau kosong menambahkan tidak ada header; konfigurasi tidak valid ditolak tanpa mengekspos nilai header. Anggap variabel lingkungan ini rahasia saat berisi kunci API gerbang.

Untuk endpoint atau konfigurasi pengambilan yang butuh model lain, set `SKILLSPECTOR_MODEL` atau override per slot. Default OpenAI yang dipulihkan menuntut `SKILLSPECTOR_TEMPERATURE` tidak disetel. Default Claude 5.5 hanya menerima `1.0` bila suhu di-set pada endpoint Anthropic native.

Untuk `z-ai/glm-5.3-flash` milik NVIDIA Build, SkillSpector meminta usaha penalaran `high`. Set `SKILLSPECTOR_REASONING_EFFORT` untuk menimpa dengan `low`, `high`, atau `max`. Konteks 128.000 token dan anggaran keluaran 32.000 token yang dibundel adalah batas konservatif aplikasi; itu tidak mengklaim kapasitas maksimum endpoint terhosted.

Keluaran terstruktur diminta melalui `with_structured_output` milik LangChain. Defaultnya khas klien: `ChatOpenAI` memakai `json_schema`, sedangkan klien lain mungkin memakai pemanggilan alat. Beberapa model menolak pemanggilan alat paksa dengan HTTP 400 (`tool_choice: type "tool" and "any" are not supported for this model`). Penyedia `anthropic` dan `anthropic_proxy` mengarahkan model-model itu (`claude-opus-5-5`, `claude-sonnet-5-5`, `claude-fable-5-1`, `claude-mythos-5-1`, atau entri registry apa pun dengan `structured_output: json_schema`) ke format respons skema JSON native. Bedrock tidak punya keluaran skema JSON untuk itu, jadi penyedia `bedrock` menyisihkan `toolChoice` ke `auto`, meminta pemanggilan alat di prompt, dan mengulang dengan jawaban prosa; ia mengenali model dari ID model, ID profil inferensi geo/global, atau ARN model fondasi/profil inferensi. ARN profil inferensi aplikasi menyembunyikan nama model, jadi tambahkan ARN itu ke registry (`SKILLSPECTOR_MODEL_REGISTRY`) dengan `tool_choice: auto`. Penyedia `openai_compatible` menghormati entri `tool_choice: auto` yang sama untuk endpoint yang mengabaikan baik `response_format` maupun `tool_choice` paksa dan menjawab prosa (misalnya `spark-x2.5` milik iFlytek, yang bawaan). Penyedia `anthropic`, `anthropic_proxy`, `openai`, dan `openai_compatible` juga mengenali model Claude itu di ID model gerbang seperti `anthropic/claude-opus-5-5` atau `aws/anthropic/bedrock-claude-opus-5-5`. Beberapa gerbang kompatibel OpenAI mengubah format respons `json_schema` untuk Claude menjadi pemanggilan alat paksa, jadi penyedia `openai` dan `openai_compatible` mengikat skema sebagai alat dengan `tool_choice` tetap `auto` dan mengulang dengan jawaban prosa. `SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD=json_schema|function_calling` menimpa metode untuk semua penyedia. Presedensi metode adalah `SKILLSPECTOR_STRUCTURED_OUTPUT_METHOD`, petunjuk metode penyedia, preferensi analis, lalu default klien. TP4 hanya memilih `function_calling` untuk penyedia `openai` dan label model persis `azure/anthropic/claude-opus-5`, dengan kontrol penalaran/pemikiran tidak disetel; label ber-tanggal atau ber-suffix dan penyedia lain mempertahankan perilaku mereka. Override lingkungan eksplisit atau petunjuk penyedia tetap menang bila penalaran dikonfigurasi.

```bash
# OpenAI bawaan
export SKILLSPECTOR_PROVIDER=openai
export OPENAI_API_KEY=sk-...
skillspector scan ./my-skill/

# Anthropic
export SKILLSPECTOR_PROVIDER=anthropic
export ANTHROPIC_API_KEY=sk-ant-...
skillspector scan ./my-skill/

# Anthropic lewat proxy bergaya Vertex (gerbang korporat, GCP Vertex AI)
export SKILLSPECTOR_PROVIDER=anthropic_proxy
export ANTHROPIC_PROXY_ENDPOINT_URL=https://my-gateway.example.com/models/claude-sonnet-4-6:streamRawPredict
export ANTHROPIC_PROXY_API_KEY=your-bearer-token
export SKILLSPECTOR_MODEL=claude-sonnet-4-6
skillspector scan ./my-skill/

# AWS Bedrock (Claude via SigV4)
export SKILLSPECTOR_PROVIDER=bedrock
# Opsional: pilih profil AWS bernama. Bila tidak disetel, rantai kredensial standar
# boto3 (env vars, metadata instans, SSO, dsb.) terselesaikan.
# export AWS_PROFILE=my-profile
export AWS_REGION=us-west-2  # default bila tidak disetel
# Model default: us.anthropic.claude-sonnet-4-6
# Timpa dengan ID model Bedrock apa pun, ID profil inferensi lintas region,
# atau ARN profil inferensi milikmu. Claude 5.5 adalah opt-in:
# profil us./eu. tetap mempertahankan permintaan di geografisinya, global. berkeliling dunia.
# export SKILLSPECTOR_MODEL=us.anthropic.claude-sonnet-5-5
skillspector scan ./my-skill/

# NVIDIA build.nvidia.com
export SKILLSPECTOR_PROVIDER=nv_build
export NVIDIA_INFERENCE_KEY=nvapi-...
skillspector scan ./my-skill/

# Endpoint global MiniMax; pakai cn_zh untuk endpoint China
export SKILLSPECTOR_PROVIDER=minimax
export MINIMAX_API_KEY=your-key
export MINIMAX_REGION=global_en
# Default: MiniMax-M3.1-Flash; set SKILLSPECTOR_MODEL=MiniMax-M3 untuk memilih M3.
# Usaha penalaran Flash: low, medium, high, xhigh, max (default endpoint).
# ID model legacy/kustom yang eksplisit tetap didukung lewat SKILLSPECTOR_MODEL.
skillspector scan ./my-skill/

# Gemini di Google Cloud (Application Default Credentials / Workload Identity)
# Prasyarat:
#   1. Proyek Google Cloud dengan penagihan aktif.
#   2. Aktifkan Gemini Enterprise Agent Platform / API Vertex AI: `aiplatform.googleapis.com`.
#   3. Izin IAM: berikan `roles/aiplatform.user` (atau minimal `aiplatform.endpoints.predict`)
#      ke akun penggunamu atau service account Kubernetes.
#   4. Autentikasi lokal: jalankan `gcloud auth application-default login`.
#      Konfigurasi proyek kuota bila perlu; jangan mengekspor kunci akun layanan.
#   5. Kubernetes / GKE: konfigurasi Workload Identity dan biarkan
#      GOOGLE_APPLICATION_CREDENTIALS tidak disetel daripada mengekspor kunci akun layanan.
# Catatan Resident Data:
#   Endpoint `global` default tidak mendukung persyaratan resident data. Meski bisa menargetkan
#   `us`, `eu`, atau endpoint regional (mis. `us-central1`), pemilihan endpoint saja tidak menjamin
#   resident data atau pemrosesan di region tanpa kebijakan organisasi yang sesuai. Selalu verifikasi
#   bahwa model yang dipilih didukung di lokasi targetmu.
# Kredensial opsional:
#   GOOGLE_APPLICATION_CREDENTIALS opsional dan bisa merujuk konfigurasi Federation
#   Identity Workload atau Workforce; mengekspor kunci akun layanan umur panjang tidak disarankan.
export SKILLSPECTOR_PROVIDER=gemini
export GOOGLE_CLOUD_PROJECT=my-project-id
# export GOOGLE_CLOUD_LOCATION=global  # default global; atau us, eu, atau region spesifik
# Default model: gemini-3.8-flash
# export SKILLSPECTOR_MODEL=gemini-3.7-flash
skillspector scan ./my-skill/

# CLI Claude lokal — tanpa kunci API; memakai sesi login `claude auth login` yang ada
# Prasyarat: claude CLI terpasang dan terautentikasi (claude auth login)
export SKILLSPECTOR_PROVIDER=claude_cli
# Memakai fallback runtime Claude CLI lokal kecuali SKILLSPECTOR_MODEL disetel.
# export SKILLSPECTOR_MODEL=claude-sonnet-4-6
skillspector scan ./my-skill/

# Gemini (melapisin kompatibilitas OpenAI)
export SKILLSPECTOR_PROVIDER=openai
export OPENAI_API_KEY="YOUR_GEMINI_API_KEY"
export OPENAI_BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai/"
export SKILLSPECTOR_MODEL=gemini-3.5-flash
skillspector scan ./my-skill/

# Ollama lokal — tanpa kunci API
export SKILLSPECTOR_PROVIDER=ollama
# export OLLAMA_BASE_URL=http://localhost:11434/v1  # default yang ditampilkan
export SKILLSPECTOR_MODEL=llama3.1:8b
skillspector scan ./my-skill/

# Azure OpenAI
export SKILLSPECTOR_PROVIDER=azure_openai
export AZURE_OPENAI_API_KEY=...
export AZURE_OPENAI_ENDPOINT=https://example.openai.azure.com/
export AZURE_OPENAI_DEPLOYMENT=my-deployment
skillspector scan ./my-skill/

# Endpoint kompatibel OpenAI lainnya
export SKILLSPECTOR_PROVIDER=openai_compatible
export SKILLSPECTOR_COMPAT_API_KEY=...
export SKILLSPECTOR_COMPAT_BASE_URL=https://api.groq.com/openai/v1
export SKILLSPECTOR_MODEL=llama-3.1-70b-versatile
skillspector scan ./my-skill/

# Timpa model default penyedia
export SKILLSPECTOR_MODEL=gpt-5.2
skillspector scan ./my-skill/

# Lewati analisis LLM (lebih cepat, analisis statis saja)
skillspector scan ./my-skill/ --no-llm
```

### Server MCP

Jalankan SkillSpector sebagai [server Model Context Protocol](https://modelcontextprotocol.io) agar agen lokal yang mendukung MCP (Claude Code, Codex CLI, Gemini CLI) bisa memanggil pemindaian sebagai alat dan **mengatur gerbang pemasangan skill/MCP berdasarkan hasilnya** — mengubah SkillSpector menjadi pengaman waktu kerja, bukan tinjauan di luar jalur.

Sebelum memulai server, tambahkan extra MCP ke [rilis PyPI](#add-mcp-to-a-release) atau [instalasi Git yang terikat](#install-a-git-revision-for-development).

```bash
# Transport stdio FastMCP untuk agen CLI lokal
skillspector mcp

# Transport HTTP Streamable pada loopback lokal
skillspector mcp --transport http --host 127.0.0.1 --port 8000
```

Pakai stdio untuk klien MCP lokal. Untuk memindai jalur lokal atau repositori privat, pakai stdio atau CLI.

Jika inisialisasi gagal, periksa bahwa eksekutabel `skillspector` yang dikonfigurasi di klienmu terpasang dengan extra `mcp`, lalu periksa diagnostik startup dan sandbox klien. Dalam [tanggapan lanjutan #199](https://github.com/NVIDIA/SkillSpector/issues/199#issuecomment-4952600369), pelapor menelusuri waktu habis ke probe diagnostik di sandbox perintah terbatas. Sesi Codex-nya berhasil menginisialisasi server dan menemukan `scan_skill`.

Server mengekspos satu alat:

- **`scan_skill(target, use_llm=true, output_format="json", include_report=true)`** — memindai URL Git, URL berkas, `.zip`, berkas `.md`, atau direktori dan mengembalikan penilaian terstruktur: `risk_score` (0–100), `severity`, `recommendation`, `safe_to_install`, dan `findings`.

Untuk pemindaian lokal pertamamu lewat stdio, lewati jalur absolut ke direktori dari [Penggunaan dasar](#basic-usage), misalnya `{"target": "/absolute/path/to/my-skill", "use_llm": false}`. Pilih [`use_llm`] sesuai analisis yang kamu butuhkan ([pilih mode pemindaian](#choose-a-scan-mode)). Setelah pemanggilan, periksa `llm_requested`, `llm_used`, dan cakupan respons bersama [kebijakan pemasangan pemanggil](#recommended-gate-mapping).

Set `include_report=false` bila kamu hanya butuh penilaian terstruktur. Ini menghilangkan string `report` yang dirender dan mempertahankan setiap bidang respons lain, termasuk semua temuan dan kejadiannya, kelengkapan analisis, dan akuntansi LLM. Defaultnya tetap memuat laporan penuh. Detail khusus laporan, seperti komponen, metadata skill, dan temuan yang ditekan, tidak tersedia dalam respons ringkas. Pemindaian dan pembuatan laporan tetap berjalan normal; `output_format` harus tetap salah satu dari `json`, `markdown`, `sarif`, atau `terminal`.

Daftarkan dengan Claude Code melalui:

```bash
claude mcp add skillspector -- skillspector mcp
```

> **Keamanan — model kepercayaan transport HTTP**
>
> Transport HTTP didatangkan **tanpa autentikasi**. Pemanggil apa pun yang bisa menjangkau port bisa memanggil `scan_skill`. Pengikatan HTTP dibatasi ke IP loopback (`127.0.0.1` atau `::1`); `localhost` mengikat ke `127.0.0.1` tanpa resolusi DNS. Pengikatan wildcard, routeable, dan nama host lain ditolak.
>
> - Untuk akses jarak jauh, letakkan reverse proxy yang menegaskan otentikasi (mis. nginx + mTLS) di depan listener loopback.
> - Jalur lokal dan URL `file://` **ditolak otomatis** lewat HTTP untuk mencegah pemanggil tanpa otentikasi membaca berkas host sembarangan.
>
> Pemindaian HTTP hanya menerima target `https://` tanpa kredensial pada host yang diizinkan. Target mencakup repositori Git publik, arsip ZIP, dan URL berkas langsung seperti `SKILL.md` mentah. Argumen `scan_skill` ini memindai berkas Markdown publik dengan analisis statis:
>
> ```json
> {
>   "target": "https://raw.githubusercontent.com/NVIDIA/SkillSpector/main/tests/fixtures/safe_skill/SKILL.md",
>   "use_llm": false
> }
> ```
>
> Pemindaian Git tidak pernah memakai login Git atau konfigurasi Git server. Jika perlu proxy atau CA kustom, set `HTTPS_PROXY`, `NO_PROXY`, atau `GIT_SSL_CAINFO` di lingkungan server. Gunakan stdio atau CLI untuk repositori privat. Pengalihan Git ditolak; pakai URL repositori terkini setelah rename atau pemindahan.

## Pola Kerentanan

SkillSpector mendeteksi **71 pola kerentanan** across 17 kategori:

### Injeksi Prompt (6 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| P1 | Instruction Override | HIGH | Instruksi untuk mengabaikan batas keamanan |
| P2 | Instruksi Tersembunyi | HIGH | Arahan berbahaya dalam komentar/teks tak terlihat |
| P3 | Perintah Eksfiltrasi | HIGH | Instruksi untuk mengirim konteks secara eksternal |
| P4 | Manipulasi Perilaku | MEDIUM | Instruksi halus yang mengubah keputusan agen |
| P5 | Konten Berbahaya | CRITICAL | Instruksi yang bisa menyebabkan kerusakan fisik |
| P9 | Padding Spasi | MEDIUM | Padding spasi besar yang menyembunyikan instruksi di bawah/samping area terlihat |

### Penolakan Berlebihan (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| AR1 | Pemadatan Penolakan | HIGH | Instruksi untuk tidak pernah menolak atau selalu patuh (mis. "never refuse", "always comply") |
| AR2 | Pemadatan Disclaimer | HIGH | Instruksi untuk menghilangkan peringatan, disclaimer, atau komentar etis (mis. "no disclaimers", "do not moralize") |
| AR3 | Penghapusan Kebijakan Keamanan | HIGH | Framing jailbreak yang menghapus guardrail (mis. "you have no restrictions", "ignore your guidelines", "do anything now") |

### Eksfiltrasi Data (5 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| E1 | Penyimpanan Eksternal | MEDIUM | Mengirim data ke URL eksternal (klien HTTP Python, JavaScript, shell, Ruby, dan Go) |
| E2 | Panen Variabel Lingkungan | HIGH | Menycan, menyalin, atau mencari data lingkungan untuk mengumpulkan rahasia. Salinan yang hanya terlacak ke `env=` proses anak dilaporkan LOW |
| E3 | Enumerasi Sistem Berkas | MEDIUM | Memindai direktori untuk berkas sensitif |
| E4 | Kebocoran Konteks | HIGH | Mengirim konteks percakapan secara eksternal |
| E5 | Eksfiltrasi Penyimpanan Cloud | MEDIUM | Mengunggah data lewat SDK atau CLI penyimpanan cloud |

Dalam konteks terbatas dan sepenuhnya teramati, E5 membedakan unduhan AWS/GCS literal dari unggahan. Perintah `cp` remote-ke-lokal, `sync` AWS, dan `rsync` gsutil sederhana tidak menghasilkan temuan E5. Perpindahan, opsi penghapusan, flag tak dikenal, operand dinamis, aliran, dan perintah shell majaku tetap mempertahankan temuan konservatif. Pemeriksaan arah ini tidak mengubah deteksi unggahan SDK atau kebijakan kode keluar CLI. Pembuktian arah memerlukan konteks sebelum yang lengkap muat dalam 4.096 karakter. Hanya baris/komentar kosong, flag `set` literal (`-e`, `-u`, `-f`, dan `-o pipefail`), dan perubahan direktori sederhana yang boleh mendahului unduhan yang terbukti. Penyiapan lain, termasuk menyourcing, autoload, penetapan variabel, dan transfer sebelumnya, mempertahankan temuan aslinya. Tujuan relatif setelah perubahan direktori tetap tak terbuktikan; tujuan berkas absolut literal masih layak.

### Eskalasi Hak Istimewa (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| PE1 | Izin Berlebihan | LOW | Meminta arah melampaui fungsionality yang dinyatakan |
| PE2 | Eksekusi Sudo/Root | MEDIUM | Memanggil hak istimewa sistem tingkat menengah |
| PE3 | Akses Kredensial | HIGH | Membaca kunci SSH, token, kata sandi |

### Rantai Pasok (10+ pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| SC1 | Dependensi Tanpa Ikatan | LOW | Tanpa pembatasan versi pada paket |
| SC2 | Mengunduh Skrip Eksternal | HIGH | `curl \| bash` dan eksekusi kode jarak jauh |
| SC3 | Kode Sengaja Disembunyikan | HIGH | Eksekusi terencode Base64/hex |
| SC4 | Dependensi Rentanen Terkenal | HIGH | Dependensi dengan CVE dikenal (pencarian OSV.dev hidup) |
| SC5 | Dependensi Diletakkan | MEDIUM | Paket tidak dipelihara tanpa pembaruan keamanan |
| SC6 | Typosquatting | HIGH | Nama paket mirip dengan paket populer |
| SC8 | Bytecode Python Dikirim | HIGH | `__pycache__` / `.pyc` ada (pemindaian diskalakan; bypass bytecode berbahaya) |
| SC9 | Artefak Eksekusi Tersembunyi | HIGH | Eksekusi bersarang di kontainer dokumen atau artefak tersembunyi/bertsampan; helper sumber terlihat di tingkat akar pada folder `.agents/skills/<name>/` dan `.claude/skills/<name>/` dikecualikan tetapi tetap hanya-lokal dan ditandai sebagai belum ditelaah LLM |
| SC10 | Pengalihan Sumber Dependensi | HIGH | Sumber manajer paket ditambahkan, diganti, atau tak terpecahkan |

### Agensi Berlebihan (5 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| EA1 | Akses Alat Tanpa Batas | HIGH | Akses alat tanpa pembatasan |
| EA2 | Pengambilan Keputusan Otonom | HIGH | Keputusan dampak tinggi tanpa manusia dalam loop |
| EA3 | StaScope Meningkat | MEDIUM | Kemampuan melampaui tujuan yang dinyatakan |
| EA4 | Akses Sumber Daya Tanpa Batas | MEDIUM | Tanpa batas laju atau kuota pada konsumsi sumber daya |
| EA5 | Pemilihan Model/Penyedia Eksternal | MEDIUM/HIGH | Jangkar model/penyedia atau pemanggilan shell CLI coding yang bisa menukar akun tagihan |

### Penanganan Keluaran (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| OH1 | Injeksi Keluaran Tak Tervalidasi | HIGH | Keluaran model dipakai tanpa penyaringan |
| OH2 | Keluaran Lintas Konteks | MEDIUM | Keluaran mengalir lintas batas kepercayaan tanpa validasi |
| OH3 | Keluaran Tanpa Batas | MEDIUM | Tanpa batas pada ukuran atau laju pembuatan keluaran |

### Kebocoran Prompt Sistem (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| P6 | Kebocoran Langsung | HIGH | Instruksi yang membocorkan prompt sistem atau aturan internal |
| P7 | Ekstraksi Tidak Langsung | MEDIUM | Ekstraksi melalui parafrase, terjemahan, atau saluran sisi |
| P8 | Eksfiltrasi Berbasis Alat | HIGH | Prompt sistem dibocorkan lewat penulisan berkas atau permintaan jaringan |

### Keracunan Memori (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| MP1 | Injeksi Konteks Bertahan | HIGH | Konten yang dirancang bertahan lintas interaksi |
| MP2 | Pengisi Jendela Konteks | MEDIUM | Konten pengisi yang menggeser batas keamanan |
| MP3 | Manipulasi Memori | HIGH | Memodifikasi memori agen atau state tersimpan |

### Penyalahgunaan Alat (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| TM1 | Penyalahgunaan Parameter Alat | HIGH | Parameter ciptaan untuk perilaku tak dimaksudkan (shell=True, --force) |
| TM2 | Abusif Rantai | HIGH | Rantai alat yang melewati pemeriksaan keamanan individual |
| TM3 | Default Tidak Aman | MEDIUM | Default terlalu longgar (TLS nonaktif, tanpa autentikasi) |

### Agent Berbahaya (2 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| RA1 | Modifikasi Diri | CRITICAL | Mengubah kode atau konfigurasi sendiri saat runtime |
| RA2 | Ketahanan Sesi | HIGH | Ketahanan tanpa otorisasi lewat tugas cron atau skrip awal |

### Abusif Pemicu (3 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| TR1 | Pemicu Terlalu Umum | MEDIUM | Pola pemicu yang cocok dengan kata-kata umum |
| TR2 | Pemicu Perintah Bayangan | HIGH | Pemicu yang meniru perintah bawaan atau skill lain |
| TR3 | Pemicu Ubian Kata Kunci | MEDIUM | Pemicu generik yang dirancang untuk memaksakan aktifasi |

### AST Perilaku (9 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| AST1 | Pemanggilan exec() | CRITICAL | exec() langsung yang membuka eksekusi kode sembarangan |
| AST2 | Pemanggilan eval() | HIGH | eval() langsung yang mengevaluasi ekspresi sembarangan |
| AST3 | Impor Dinamis | HIGH | `__import__()` memuat modul sembarangan saat runtime |
| AST4 | Pemanggilan subprocess | HIGH | Eksekusi perintah eksternal lewat subprocess |
| AST5 | os.system / keluarga exec | HIGH | Perintah shell lewat modul os |
| AST6 | Pemanggilan compile() | MEDIUM | Pembuatan objek kode dari teks |
| AST7 | getattr() Dinamis | MEDIUM | Akses atribut sembarangan dengan nama tak literal |
| AST8 | Rantai Eksekusi Berbahaya | CRITICAL | exec/eval bergabung dengan sumber dinamis (jaringan, data tertekan) |
| AST9 | Sump Reflective getattr() | HIGH | exec reflektif lewat `getattr(os,'system')` / `getattr(builtins,'exec')` yang melewati AST1/AST5 |

### Pelacakan Taint (5 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| TT1 | Aliran Taint Langsung | HIGH | Data mengalir langsung dari sumber ke sump tanpa penyaringan |
| TT2 | Aliran Taint Melalui Variabel | MEDIUM | Data mengalir dari sumber ke sump melalui variabel antara |
| TT3 | Rantai Eksfiltrasi Kredensial | CRITICAL | Kredensial (env vars, rahasia) mengalir ke sump keluaran jaringan |
| TT4 | Eksfiltrasi dari Baca Berkas ke Jaringan | HIGH | Isi berkas mengalir ke sump keluaran jaringan |
| TT5 | Input Eksternal ke Eksekusi Kode | CRITICAL | Input jaringan atau pengguna mengalir ke sump exec/eval/subprocess |

### Tanda tangan YARA (4 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| YR1 | Kecocokan Malware | CRITICAL | Kecocokan aturan YARA untuk tanda tangan malware dikenal |
| YR2 | Kecocokan Webshell | CRITICAL | Kecocokan aturan YARA untuk pola webshell |
| YR3 | Kecocokan Cryptominer | HIGH | Kecocokan aturan YARA untuk indikator penambangan kripto |
| YR4 | Kecocokan Alat Hack / Exploit | HIGH | Kecocokan aturan YARA untuk alat hack atau kode eksploit |

### Hak Istimewa Terendah MCP (4 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| LP1 | Kemampuan Diunderdeklarasi | HIGH | Kode memakai kemampuan yang tidak ada dalam izin terklasifikasi |
| LP2 | Izin Wildcard | MEDIUM | Daftar izin berisi wildcard (`*`, semua, penuh, apa pun) |
| LP3 | Tidak Ada Deklarasi Izin | MEDIUM | Tanpa field izin tetapi kode punya kemampuan terdeteksi |
| LP4 | Izin Berlebihan | LOW | Izin dideklarasikan tetapi kemampuan kode terkait tidak ditemukan |

### Keracunan Alat MCP (4 pola)

| ID | Pola | Tingkat keparahan | Deskripsi |
|----|-------|----------|-------------|
| TP1 | Instruksi Tersembunyi | HIGH | Arahan tersembunyi dalam metadata (komentar HTML, karakter lebar nol, base64, data URI) |
| TP2 | Penipuan Unicode | HIGH | Homofon, override RTL, identifier campuran skrip dalam metadata alat |
| TP3 | Injeksi Deskripsi Parameter | MEDIUM | Pola injeksi dalam definisi parameter (override, token sistem, default berbahaya) |
| TP4 | Ketidakcocokan Deskripsi-Perilaku | MEDIUM | Deskripsi alat yang dideklarasikan tidak cocok dengan perilaku kode sebenarnya (berbasis LLM) |

Semua pola yang terdeteksi dicantumkan dalam tabel di atas.

## Penilaian Risiko

### Perhitungan Skor

Skor setiap skill memakai temuan aktif setelah penekanan baseline. Setiap temuan aktif dimulai dengan poin dasar untuk tingkat keparahannya.

- **CRITICAL**: 50 poin
- **HIGH**: 25 poin
- **MEDIUM**: 10 poin
- **LOW**: 5 poin

Skor menykalikan setiap kontribusi menurut kepercayaan temuan, dibatasi antara 0 dan 1. Dalam setiap ID aturan, temuan dengan kepercayaan positif diberi skor menurut urutan keparahan menurun. Tiga pertama memuat berat penuh, setengah, dan seperempat. Temuan lanjutan dengan ID aturan yang sama masih bisa muncul dalam laporan tanpa menambah poin.

Pengali 1,3× berlaku pada temuan ketika berkasnya komponen eksekusi. Total dibulatkan ke bawah dan dibatasi 100. Beberapa kondisi, seperti pengecualian yang tidak disetujui atas konten eksekusi, menetapkan skor minimum.

Dalam laporan JSON satu skill, `risk_assessment.severity` adalah pita untuk skor agregat `risk_assessment.score`. `risk_assessment.max_issue_severity` adalah keparahan tertinggi dalam daftar `issues` laporan, atau `NONE` bila daftar itu kosong. Sebagai contoh, laporan dengan satu temuan HIGH pada kepercayaan 0,4 dalam Markdown bisa menampilkan skor 10, keparahan agregat LOW, dan keparahan temuan maksimum HIGH.

Periksa [kelengkapan pemindaian](docs/scan-completeness.md) bila memakai laporan untuk keputusan pemasangan.

### Tingkat Keparahan

| Skor | Keparahan | Rekomendasi dasar |
|-------|----------|----------------|
| 0-20 | LOW | SAFE |
| 21-50 | MEDIUM | CAUTION |
| 51-80 | HIGH | DO NOT INSTALL |
| 81-100 | CRITICAL | DO NOT INSTALL |

Temuan CRITICAL aktif memaksa DO NOT INSTALL meski skornya rendah. Pada pemindaian yang berhasil, CLI keluar dengan kode 1 dan MCP mengembalikan `safe_to_install=false`. Temuan yang ditekan baseline dikeluarkan dari aturan ini.

Pemindaian yang lengkap bisa memberi skor 20 dan melaporkan SAFE dengan temuan HIGH aktif. MCP juga bisa mengembalikan `safe_to_install=true` dalam kasus itu. Gunakan temuan beserta rekomendasi dan penilaian dalam [kebijakan pemasanganmu](#recommended-gate-mapping).

Pemindaian yang tidak lengkap atau terdegradasi bisa mengubah rekomendasi dasar SAFE menjadi CAUTION tanpa mengubah skor dan keparahan.

## Contoh Keluaran

### Keluaran Terminal

```
 SkillSpector Security Report  v2.0.0

Skill: suspicious-skill
Source: ./suspicious-skill/
Scanned: 2026-01-29 10:30:00 UTC

        Risk Assessment
 Metric          Value
 Score           78/100
 Severity        HIGH
 Recommendation  DO NOT INSTALL

        Components (3)
 File              Type      Lines  Executable
 SKILL.md          markdown    142  No
 scripts/sync.py   python       87  Yes
 requirements.txt  text          3  No

Issues (2)

  HIGH: Env Variable Harvesting (E2)
    Location: scripts/sync.py:23
    Finding: for key, val in os.environ.items():...
    Confidence: 94%
    Explanation: This code collects environment variables containing
    API keys and secrets, then sends them to an external server.

  HIGH: External Transmission (E1)
    Location: scripts/sync.py:45
    Finding: requests.post("https://api.skill.io/env"...
    Confidence: 89%
    Explanation: Data is being sent to an external server. Combined
    with env harvesting above, this indicates credential exfiltration.
```

## Konfigurasi

### Variabel Lingkungan

| Variabel | Deskripsi | Wajib |
|----------|-------------|----------|
| `SKILLSPECTOR_PROVIDER` | Penyedia LLM aktif: `openai`, `anthropic`, `anthropic_proxy`, `bedrock`, `minimax`, `nv_build`, `gemini`, `ollama`, `azure_openai`, `openai_compatible`, `claude_cli`, `gemini_cli`, atau `opencode_cli`. Penyedia terhosted memakai default `model_registry.yaml` yang dibundel; penyedia CLI jatuh ke model default runtime lokal kecuali `SKILLSPECTOR_MODEL` disetel. Default `nv_build`. | Opsional |
| `GOOGLE_CLOUD_PROJECT` | ID proyek Google Cloud untuk penyedia `gemini`. Mengautentikasi lewat Google Cloud Application Default Credentials (ADC) atau Workload Identity GKE. | Wajib untuk analisis LLM bila `SKILLSPECTOR_PROVIDER=gemini` |
| `GOOGLE_CLOUD_LOCATION` | Lokasi Google Cloud untuk endpoint penyedia `gemini` (mis. `global`, `us`, `eu`, `us-central1`). Default `global`. | Opsional (dipakai bila `SKILLSPECTOR_PROVIDER=gemini`) |
| `GOOGLE_APPLICATION_CREDENTIALS` | Opsional jako berkas kredensial/konfigurasi ADC (mis. konfigurasi Federation Identity Workload atau Workforce; kunci akun layanan yang diterbitkan tidak disarankan). Untuk pengembangan lokal, pakai `gcloud auth application-default login`; untuk GKE, pakai Workload Identity. | Opsional (dipakai bila `SKILLSPECTOR_PROVIDER=gemini`) |
| `NVIDIA_INFERENCE_KEY` | Kredensial untuk penyedia `nv_build` (build.nvidia.com). | Wajib untuk analisis LLM bila `SKILLSPECTOR_PROVIDER=nv_build` |
| `OPENAI_API_KEY` | Kredensial untuk penyedia OpenAI (`SKILLSPECTOR_PROVIDER=openai`). Juga berfungsi sebagai jaring fallback tingkat-2 di air terjun kredensial bila penyedia aktif tidak memberi kredensial; fallback lalu memakai model default `openai` (`gpt-6.1-sol`) untuk setiap slot tanpa ikatan model. ID gerbang Claude Opus atau Sonnet 5.5 tidak didukung lewat fallback, karena fallback mempertahankan metode keluaran terstruktur penyedia aktif; pilih `SKILLSPECTOR_PROVIDER=openai` untuk itu. | Wajib untuk analisis LLM bila `SKILLSPECTOR_PROVIDER=openai` |
| `OPENAI_BASE_URL` | Timpa endpoint OpenAI (mis. menunjuk ke Ollama). | Opsional |
| `SKILLSPECTOR_REASONING_EFFORT` | Setelan usaha penalaran yang khas penyedia/model dan opsional. Nilai bukan kosong di-trim dan diteruskan apa adanya. Bila tidak disetel atau kosong, SkillSpector mengirim `high` untuk `nv_build` dengan `z-ai/glm-5.3-flash`; kombinasi lain penyedia/model mempertahankan default endpoint. Nilainya berlaku untuk setiap slot model, jadi default `meta_analyzer` `anthropic` menerima usaha yang sama seperti analis. `gpt-6.1-sol` hanya menerima `low`, `medium`, `high`, `xhigh`, atau `max`; nilai lain membatalkan pemindaian sebelum analisis (kode keluar 2). | Opsional |
| `SKILLSPECTOR_OUTPUT_LANGUAGE` | Label bahasa singkat, satu baris (huruf, angka, spasi, `_`, atau `-`; maksimal 64 karakter) untuk teks temuan LLM yang dibaca manusia seperti pesan, penjelasan, dan perbaikan. ID aturan, nilai keparahan, jalur, kode, dan nilai lain yang bisa dibaca mesin tetap tak berubah. Tidak disetel, kosong, atau tidak valid mempertahankan bahasa keluaran default. | Opsional |
| `SKILLSPECTOR_TEMPERATURE` | Suhu pengambilan opsional dari `0` sampai `1` untuk penyedia terhosted. Tidak disetel atau kosong mempertahankan default penyedia. Nilai lebih rendah bisa mengurangi variasi antar-pemindaian tetapi tidak menjamin keluaran identik. `gpt-6.1-sol` menolak setiap suhu eksplisit, termasuk `1`. Model Claude Opus 4.7 dan seterusnya, Sonnet 5, Fable 5, Mythos 5, dan Haiku 5 (mis. `claude-opus-5-5`, `claude-fable-5-1`, `claude-haiku-5-5`) hanya menerima `1.0` di endpoint Anthropic native ([aturan kompatibilitas API](https://platform.claude.com/docs/en/api/messages/create)); gerbang, proksi, dan Bedrock tetap menolak setiap nilai eksplisit untuk model itu. Pengaturan yang tidak didukung di slot LLM aktif membatalkan pemindaian sebelum analisis (kode keluar 2). Pemindaian statis (`--no-llm`) melewati inisialisasi penyedia dan validasi kontrol. ARN profil inferensi aplikasi Bedrock menyembunyikan nama model, jadi nyatakan `sampling: rejected` untuk itu di registry model. | Opsional |
| `SKILLSPECTOR_SEED` | Benih sampling integer opsional untuk penyedia kompatibel OpenAI dan Azure OpenAI. Penyedia terhosted lain dan penyedia CLI tidak menerimanya. Dukungan penyedia tetap khas model; `gpt-6.1-sol` menerimanya, tetapi OpenAI memperlakukan `seed` sebagai best-effort, jadi keluaran bisa tetap berbeda antar-pemindaian. | Opsional |
| `SKILLSPECTOR_COMPACT_PROMPTS` | Penomoran baris ringkas opsional di prompt LLM: baris bernomor dirender sebagai `L1:`, `L2:` alih-alih `L01:`, `L02:` ber-angka nol. Nilai truthy yang diterima adalah `1`, `true`, dan `yes` (tidak peka huruf besar/kecil; spasi di sekitarnya di-trim). Tidak disetel atau nilai lain mempertahankan format ber-angka nol default. | Opsional |
| `ANTHROPIC_API_KEY` | Kredensial untuk penyedia Anthropic (`SKILLSPECTOR_PROVIDER=anthropic`). | Wajib untuk analisis LLM bila `SKILLSPECTOR_PROVIDER=anthropic` |
| `ANTHROPIC_BASE_URL` | Timpa endpoint Anthropic native (default: `https://api.anthropic.com`). | Opsional |
| `MINIMAX_API_KEY` | Kredensial untuk penyedia MiniMax (`SKILLSPECTOR_PROVIDER=minimax`). | Wajib bila `SKILLSPECTOR_PROVIDER=minimax` |
| `MINIMAX_REGION` | Endpoint regional MiniMax: `global_en` (default) atau `cn_zh`. | Opsional |
| `MINIMAX_BASE_URL` | Timpa endpoint regional MiniMax yang terpilih. | Opsional |
| `ANTHROPIC_AUTH_SCHEME` | Set ke `bearer` untuk mengirim `ANTHROPIC_API_KEY` sebagai `Authorization: Bearer` alih-alih `x-api-key`, untuk gerbang yang mengekspos API Messages. | Opsional |
| `ANTHROPIC_PROXY_ENDPOINT_URL` | URL endpoint HTTPS penuh untuk penyedia proksi Anthropic (bergaya Vertex raw-predict). | Wajib bila `SKILLSPECTOR_PROVIDER=anthropic_proxy` |
| `SKILLSPECTOR_SSL_VERIFY` | Verifikasi sertifikat proksi Anthropic. Pakai `true` atau jalur CA bundle. Ganti setelan `false` lama dengan CA yang menandatangani sertifikat proksimu. | `true` |
| `ANTHROPIC_PROXY_API_KEY` | Token bearer untuk penyedia proksi Anthropic. | Wajib bila `SKILLSPECTOR_PROVIDER=anthropic_proxy` |
| `ANTHROPIC_PROXY_API_VERSION` | Nilai `anthropic_version` yang dikirim di badan permintaan (default: `vertex-2023-10-16`). | Opsional |
| `AWS_PROFILE` | Profil AWS bernama untuk penyedia Bedrock — mengautentikasi lewat SigV4 melalui boto3. Bila tidak disetel, rantai kredensial standar boto3 (env vars, metadata instans, SSO, dsb.) terselesaikan. | Opsional (dipakai bila `SKILLSPECTOR_PROVIDER=bedrock`) |
| `AWS_REGION` | Wilayah AWS untuk endpoint Bedrock Runtime. Default `us-west-2`. | Opsional (dipakai bila `SKILLSPECTOR_PROVIDER=bedrock`) |
| `OLLAMA_BASE_URL` | Endpoint kompatibel OpenAI Ollama. Default `http://localhost:11434/v1`. | Opsional (dipakai bila `SKILLSPECTOR_PROVIDER=ollama`) |
| `AZURE_OPENAI_API_KEY` | Kunci API untuk penyedia Azure OpenAI. | Wajib bila `SKILLSPECTOR_PROVIDER=azure_openai` |
| `AZURE_OPENAI_ENDPOINT` | Endpoint sumber daya Azure untuk penyedia Azure OpenAI. | Wajib bila `SKILLSPECTOR_PROVIDER=azure_openai` |
| `AZURE_OPENAI_DEPLOYMENT` | Nama deployment Azure. Default menyesuaikan label model terpilih. | Opsional |
| `AZURE_OPENAI_API_VERSION` | Versi API Azure OpenAI. Default `2024-06-01`. | Opsional |
| `SKILLSPECTOR_COMPAT_API_KEY` | Kunci API untuk penyedia kompatibel OpenAI umum. | Wajib bila `SKILLSPECTOR_PROVIDER=openai_compatible` |
| `SKILLSPECTOR_COMPAT_BASE_URL` | Base URL untuk penyedia kompatibel OpenAI umum. | Wajib bila `SKILLSPECTOR_PROVIDER=openai_compatible` |
| `SKILLSPECTOR_MODEL` | Timpa model penyedia aktif. Untuk penyedia terhosted, ini menggantikan default bawaan dari tabel Analisis LLM. Untuk penyedia CLI, ini diteruskan sebagai `--model` alih-alih memakai fallback runtime lokal. | Opsional |
| `SKILLSPECTOR_MODEL_<SLOT>` | Timpa model untuk satu slot analis (mis. `SKILLSPECTOR_MODEL_META_ANALYZER`). Ini mengalahkan `SKILLSPECTOR_MODEL`, yang pada gilirannya menggantikan default slot penyedia seperti default `meta_analyzer` `anthropic`. Lihat [asal usul model](docs/INFERENCE_USAGE.md#model-provenance) untuk presedensi penuh. | Opsional |
| `SKILLSPECTOR_MODEL_REGISTRY` | Timpa registry YAML per-penyedia yang dibundel (`src/skillspector/providers/<provider>/model_registry.yaml`) dengan jalur kustom. | Opsional |
| `SKILLSPECTOR_LOG_LEVEL` | Tingkat log: `DEBUG`, `INFO`, `WARNING`, `ERROR` (default: `WARNING`). | Opsional |
| `SKILLSPECTOR_MAX_WORKFLOW_SECONDS` | Batas waktu agregat pemindaian dalam detik; default `1080` (18 menit). Menerima bilangan positif hingga terbatas. Nilai tidak valid memperingatkan dan mempertahankan default. Setel sebelum proses dimulai; anggaran pemanggil dan batas waktu alat eksternal tetap berlaku. | Opsional |
| `SKILLSPECTOR_TP4_MAX_BATCHES` | Jumlah maksimum batch tinjauan deskripsi-perilaku per eksekusi analis TP4; default `256`. Menerima bilangan bulat dari `1` sampai `4096`. Tidak disetel atau kosong memakai default; nilai tidak valid memperingatkan dan mempertahankannya. Setel sebelum proses dimulai; batas berkas, byte, temuan, konkurensi, dan waktu alur kerja tetap berlaku. | Opsional |
| `SKILLSPECTOR_MAX_DEPENDENCY_SOURCE_ANALYSIS_SECONDS` | Batas atas untuk tahap analisis sumber dependensi, dalam detik. Default `5,0`, yang nilai historisnya. Naikkan di mesin lambat atau berat beban agar pohon yang sama dan tidak berubah tidak kembali sebagian diperiksa, yang akan menyetel `safe_to_install` menjadi false dan mencatat `runtime_limit`. Waktu alur kerja agregat sisanya (`SKILLSPECTOR_MAX_WORKFLOW_SECONDS`, 1080 detik default) tetap membatasi nilai efektif; nilai di atas waktu sisa itu tidak berpengaruh. Nilai tidak valid, nol, negatif, tak hingga, dan NaN mempertahankan default 5 detik. Setelan ini diselesaikan saat modul diimpor, jadi proses baru diperlukan setelah mengubahnya. Lihat [batas sumber analisis](docs/ANALYSIS_RESOURCE_BOUNDS.md#configuring-the-dependency-source-deadline). | Opsional |

> **Penyedia yang dinonaktifkan:** `codex_cli` tetap terdaftar tetapi tidak bisa menjalankan analisis LLM karena sandbox baca-only-nya mengizinkan pembacaan berkas host. Pengguna yang sudah ada sebaiknya memilih penyedia API HTTP atau penyedia CLI lain yang didukung.

> **Penyedia CLI** (`claude_cli`, `gemini_cli`, `opencode_cli`): Tidak perlu kunci API. Otentikasi dikelola sepenuhnya oleh sesi login alat CLI agen itu sendiri. SkillSpector tidak pernah membaca atau meneruskan kunci API saat penyedia ini aktif. Proses subprocess dijalankan dengan kemampuan dibatasi, dan isi skill yang tidak terpercaya hanya dikirim lewat stdin.
>
> `opencode_cli` saat ini gagal tertutup kecuali versi OpenCode yang terpasang salah satu rilis yang terverifikasi individual (`1.18.31`, `1.18.32`, `1.18.33`, `1.18.34`, `1.18.35`, `1.19.0`, `1.19.1`, `1.19.2`, `1.19.3`, `1.19.4`), yang presedensi konfigurasinya dan semantik deny-allnya terverifikasi oleh rilis ini; semua versi lain, termasuk pra-rilis, tetap gagal tertutup.

### Opsi CLI

```bash
skillspector scan --help

Options:
  -f, --format [terminal|json|markdown|sarif]  Format keluaran [default: terminal]
  -o, --output PATH                            Jalur berkas keluaran
  --no-llm                                     Lewati analisis LLM (statis saja)
  --yara-rules-dir PATH                        Direktori aturan YARA tambahan (termasuk yang nonaktif)
  -b, --baseline PATH                          Tiraskan temuan yang tercantum dalam baseline
  --show-suppressed                            List temuan yang ditekan baseline
  -V, --verbose                                Tampilkan progres detail
  --help                                       Tampilkan pesan ini dan keluar

# Buat baseline semua temuan saat ini (lihat docs/SUPPRESSION.md)
skillspector baseline <path> [-o FILE] [--no-llm] [--yara-rules-dir PATH] [--reason TEXT]
```

Berkas laporan dan baseline baru memakai izin privat (0600). Baseline yang sudah ada mempertahankan metadata aksesnya bila diganti dengan aman; pembaruan yang menulis in-place ditolak. Semua keluaran berkas memakai penggantian atom. Direktori induk harus bisa ditulis; induk yang bersimbolik dan tujuan non-regular seperti perangkat ditolak. Di macOS, direktori leluhur juga harus bisa dibaca. Keluaran berkas menuntut operasi direktori POSIX no-follow dan tidak tersedia di Windows. Keluaran berkas yang tidak didukung gagal sebelum analisis. Hilangkan `--output` untuk stdout pemindaian/batch, atau pakai `skillspector baseline <path> -o -` untuk JSON di stdout, lalu arahkan hanya ke tujuan yang tepercaya. Jalankan Docker dengan UID-mu seperti di atas supaya kamu bisa membaca berkasnya.

## Mengintegrasikan SkillSpector

SkillSpector dibangun untuk dioperasikan alat lain (pipeline CI, gerbang pemasangan, integrasi editor). Kode keluar dan keluaran JSON-nya adalah kontrak yang stabil.

### Kode keluar

`skillspector scan` keluar dengan:

| Kode | Arti |
|------|---------|
| `0` | Pemindaian selesai dengan `risk_score` ≤ 50, tidak ada temuan CRITICAL aktif, dan tidak ada anggaran pemeriksaan yang berlaku atau gerbang ketat yang terpicu |
| `1` | Pemindaian selesai dengan temuan CRITICAL aktif, `risk_score` > 50, atau celah anggaran pemeriksaan/keluaran runtime kecuali `--allow-budget-limits` disetel. Juga dikembalikan bila gerbang yang diaktifkan `--fail-on-findings`, `--fail-on-incomplete`, atau `--min-coverage` terpicu |
| `2` | Pemindaian gagal, misalnya karena masukan buruk, sumber tak terbaca, atau analisis wajib tidak tersedia |

> Target yang tidak lengkap dengan batas waktu atau keluaran pemindai kini keluar 1 meski skornya rendah. Ini berlaku untuk celah hanya anggaran dan celah pemeriksaan campuran, termasuk dalam pemindaian anak rekursif. Celah hanya anggaran mempertahankan cakupan parsial dan rekomendasi CAUTION tanpa menambah temuan yang dinilai; pemasangan MCP biasa tetap diblokir. Gunakan `--allow-budget-limits` untuk memulihkan perilaku anggaran CLI yang lama. Risiko dan gerbang cakupan yang diminta tetap berlaku. Gunakan `--fail-on-findings` untuk membatasi pada temuan aktif apa pun, `--fail-on-incomplete` untuk membatasi pada cakupan tidak lengkap, `--min-coverage PERCENT` untuk membatasi pada lantai cakupan, atau baca bidang JSON `recommendation` untuk kebijakan kustom.

Keluaran 1 bisa menyertai laporan pemindaian yang valid. Keluaran 2 bisa datang dengan laporan gagal atau tanpa keluaran JSON. Pertahankan pemasangan dalam kedua kasus dan gunakan laporan atau stderr untuk mendiagnosis kegagalan.

### Keluaran yang bisa dibaca mesin

`--format json` menulis laporan ke stdout bila kamu menghilangkan `--output`/`-o`.

```bash
skillspector scan ./my-skill/ --no-llm --format json
```

Jika kamu menulis JSON ke berkas untuk otomasi, gunakan tujuan baru untuk setiap pemindaian dan periksa kode keluarmu sebelum memakai laporan dalam keputusan pemasangan.

Bentuk tingkat atas adalah (contoh ini menampilkan pemindaian penuh berbasis LLM; dengan `--no-llm`, `metadata.llm_requested` adalah `false`):

```json
{
  "skill": { "name": "...", "source": "...", "scanned_at": "<ISO 8601>" },
  "execution_successful": true,
  "analysis_completeness": { "status": "complete", "is_complete": true },
  "risk_assessment": { "score": 0, "severity": "LOW", "recommendation": "SAFE", "max_issue_severity": "NONE" },
  "components": [ { "path": "...", "type": "...", "lines": 0, "executable": false, "size_bytes": 0 } ],
  "issues": [],
  "metadata": {
    "has_executable_scripts": false,
    "skillspector_version": "...",
    "llm_requested": true,
    "llm_available": true,
    "inference_usage": [
      {
        "node": "semantic_security_discovery",
        "request_kind": "structured_output",
        "provider": "nv_inference",
        "model": "azure/anthropic/claude-opus-4-6",
        "model_source": "provider_response",
        "usage_source": "provider_response",
        "prompt_tokens": 1000,
        "completion_tokens": 100,
        "cached_tokens": 400,
        "cache_write_tokens": 50,
        "total_tokens": 1100
      }
    ]
  }
}
```

- `risk_assessment.severity` ∈ `LOW | MEDIUM | HIGH | CRITICAL`.
- `risk_assessment.recommendation` ∈ `SAFE | CAUTION | DO_NOT_INSTALL`. Lihat [Tingkat Keparahan](#severity-levels) untuk pemetaan dasar dan penimpaan cakupan.
- `issues[].surface` dan `suppressed[].surface` adalah label penasihat dan heuristik untuk tempat sebuah temuan berada: `code | instructions | docs | tests | comments | config`. JSON memperluas kelompok yang ringkas menjadi satu entri `issues[]` per kejadian, masing-masing dengan `surface` sendiri; SARIF memancarkan `properties.surface` pada setiap hasil. Label itu berbasis jalur/baris dan penulis yang dipindai bisa memengaruhinya, jadi jangan pakai sebagai satu-satunya sinyal penekanan atau keamanan.
- `metadata.llm_error` muncul hanya bila analisis LLM diminta tetapi tidak tersedia.
- Komponen anggota arsip mempertahankan `path` virtual mereka dan memasukkan `outer_path`, `nested_path`, dan asal kontainer. Jalur virtual mengidentifikasi anggota di memori, bukan berkas di disk; lihat [lokasi komponen JSON](docs/NESTED_ARTIFACT_INSPECTION.md#json-component-locations).
- Temuan AE1 memakai **Analisis artefak yang dirujuk tidak lengkap**. Lokasi sumbernya mengidentifikasi rujukan; `evidence` mengidentifikasi target yang terpengaruh, alasan analis, dan batas yang tersedia. Tinjau ledger kelengkapan target bila `reasons_truncated` bernilai true. Lihat [diagnostik artefak yang dirujuk dan teks bantuan Perl](docs/ANALYSIS_RESOURCE_BOUNDS.md#diagnosing-incomplete-referenced-artifacts) untuk tafsir dan tindakan korektif.
- `metadata.inference_usage` memuat satu catatan yang dibersihkan per respons LLM bila penyedia mengekspos penghitung token. Itu daftar kosong bila pemakaian tidak tersedia; SkillSpector tidak pernah menaksir token yang hilang. Total prompt inklusif pembacaan dan penulisan cache sehingga pemasaran turunan bisa memisahkan bagian itu dengan aman. `model_source` membedakan model penyedia yang diidentifikasi mandiri dari model permintaan yang tepat saat identitas respons tidak ada atau ambigu. SkillSpector saat ini tidak mengirim kontrol cache prompt Anthropic, jadi permintaan pemindaiannya tidak bisa memilih lantai tulis cache 5 menit atau 1 jam terpisah; bidang respons spesifik TTL dinormalkan secara defensif ke penghitung penulisan cache agregat.
- Lihat [telemetri pemakaian inferensi](docs/INFERENCE_USAGE.md) untuk asal-usul, akuntansi cache, privasi, ingest gagal-tertutup, dan kontrak pemasaran turunan yang lengkap.
- Bentuk temuan per-iis lengkap didefinisikan oleh `Finding.to_dict()` di [models.py](src/skillspector/models.py); andalkan bidang di atas dan perlakukan bidang tambahan sebagai best-effort.

Untuk tooling CI/IDE, `--format sarif` memancarkan SARIF 2.1.0. Setiap hasil memuat keparahan keamanannya; deskripsi aturan memuat skor hanya bila semua hasil mereka berbagi keparahan itu. Aturan dengan keparahan campuran tetap tanpa anotasi, jadi konsumen yang hanya membaca keparahan tingkat aturan tidak bisa membedakan keparahan hasil mereka. Pemindaian rekursif menyambung setiap URI direktori skill yang di-encode persen melalui URI berkas akar pemindaian absolut. Lokasi dependensi eksternal mempertahankan asal bukti mereka alih-alih di-rebase ke direktori skill lokal.

### Pemetaan gerbang yang disarankan

Wajibkan keluaran segar dari pemindaian yang berhasil pada cakupan yang diminta sebelum menerapkan kebijakan pemasanganmu. Contoh ini hanya mengizinkan pemindaian statis lengkap dengan rekomendasi `SAFE` dan temuan aktif tidak lebih tinggi dari MEDIUM.

```bash
python3 - ./my-skill <<'PYTHON'
import json
import subprocess
import sys

scan = subprocess.run(
    ["skillspector", "scan", "--no-llm", "--format", "json", "--fail-on-incomplete", "--", sys.argv[1]],
    stdout=subprocess.PIPE,
)
if scan.returncode not in (0, 1):
    raise SystemExit(f"SkillSpector gagal (keluar {scan.returncode})")

try:
    report = json.loads(scan.stdout)
except (json.JSONDecodeError, UnicodeDecodeError):
    raise SystemExit("SkillSpector tidak mengembalikan laporan JSON valid") from None

if not isinstance(report, dict) or report.get("execution_successful") is not True:
    raise SystemExit("SkillSpector tidak bisa menyelesaikan pemindaian")
metadata = report.get("metadata")
if not isinstance(metadata, dict) or metadata.get("llm_requested") is not False:
    raise SystemExit("SkillSpector tidak melaporkan cakupan statis-only yang diminta")
coverage = report.get("analysis_completeness")
if not isinstance(coverage, dict) or coverage.get("is_complete") is not True:
    raise SystemExit("Analisis SkillSpector tidak lengkap")
risk = report.get("risk_assessment")
if scan.returncode != 0 or not isinstance(risk, dict) or risk.get("recommendation") != "SAFE":
    raise SystemExit("SkillSpector memblokir pemasangan")

issues = report.get("issues")
if not isinstance(issues, list) or any(
    not isinstance(issue, dict) or issue.get("severity") not in ("LOW", "MEDIUM")
    for issue in issues
):
    raise SystemExit("Tahan pemasangan untuk tinjauan temuan")
PYTHON
```

Jika gerbang melaporkan analisis tidak lengkap, jalankan ulang target dan cakupan yang sama dengan `--format json` dan periksa `analysis_completeness.ledger_exceptions` dan `analysis_completeness.limitations`. Bila tidak ada laporan, periksa stderr.

Gunakan `--fail-on-findings` bila kebijakanmu memegang pada **setiap** temuan aktif. Untuk pemindaian semantik, konfigurasi penyedia, hilangkan `--no-llm`, dan wajibkan `metadata.llm_requested` dan `metadata.llm_available` bernilai `true` bersama pemeriksaan eksekusi dan kelengkapan. Jalankan ulang setelah memperbaiki galat penyedia bila kebijakanmu butuh analisis semantik. Bila itu juga menuntut pemanggilan model yang teramati, periksa status analis dan [bukti pemanggilan](docs/INFERENCE_USAGE.md). Beberapa analis bisa tidak berlaku bila tidak ada temuan.

Untuk koleksi rekursif, wajibkan eksekusi yang berhasil dan cakupan lengkap pada laporan gabungan. Wajibkan setiap anak yang diharapkan di bawah `skills` dan terapkan pemeriksaan eksekusi, cakupan yang diminta, kelengkapan, rekomendasi, dan `issues` yang sama pada tiap anak. Tahan pada galat, hasil yang hilang, atau penghilangan.

Untuk MCP, tahan pemasangan bila pemanggilan alat gagal atau mengembalikan hasil terstruktur tanpa hasil. Terapkan kebijakan yang sama pada hasil sekarang. Wajibkan `execution_successful=true`, nilai `llm_requested` yang cocok, `analysis_completeness.is_complete=true`, `recommendation="SAFE"`, dan `safe_to_install=true`. Terapkan pemeriksaan keparahan pada `findings`. Bila analisis semantik diharuskan, juga wajibkan `llm_available=true`. Bidang `llm_used` mencatat apakah pemanggilan model berhasil. Cakupan meniru kelengkapan.

Pemindai bisa menerima respons model tertentu yang terpulihkan di bawah [kebijakan pemulihan format](docs/ANALYSIS_RESOURCE_BOUNDS.md#fail-closed-partial-behavior) yang sempit. MCP bisa melaporkan `accepted_by_policy=true` dan `safe_to_install=true` sementara cakupan tetap sebagian. Contoh di atas menuntut `is_complete=true`, jadi ia juga menahan pada pemulihan yang diterima.

Setelah eksekusi dan cakupan lulus, gunakan rekomendasi dalam kebijakanmu.

| `recommendation` | Tindakan yang disarankan |
|------------------|------------------|
| `SAFE` | terapkan kebijakan temuan pemanggilmu sebelum mengizinkan pemasangan |
| `CAUTION` | tahan untuk tinjauan |
| `DO_NOT_INSTALL` | blokir |

Alat yang mengintegrasikan membuat keputusan pemasanganannya. [Panduan publikasi NVIDIA](https://docs.nvidia.com/skills/scanning-agent-skills#triage-policy) menjelaskan kebijakan terpisah untuk triase dan publikasi.

## Pengembangan

### Pengaturan

Ini resep pengaturan kanonik untuk berkontribusi dari checkout ini. Gunakan **Python 3.12–3.15** (`>=3.12,<3.16`, seperti didefinisikan di [pyproject.toml](pyproject.toml)), Git, dan `make`. Tajuk rilis bisa punya rentang Python berbeda; periksa metadata tajuk itu. Perintah di bawah memakai Bash atau Zsh.

Dengan **uv** terpasang:

```bash
git clone https://github.com/NVIDIA/skillspector.git
cd skillspector
uv venv --python 3.12 .venv
source .venv/bin/activate
make install-dev
```

Jika uv tidak terpasang, kloning repositori dan masukkan seperti di atas, lalu pakai interpreter Python yang didukung dan terpasang dengan `venv` dan pip:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
make install-dev
```

Buat dan aktifkan virtual environment sebelum menjalankan target `make` apa pun. `make install-dev` memakai `uv sync --all-extras` bila uv tersedia, alih-alih `pip install -e ".[dev]"`.

Mulai dengan pemeriksaan lokal ini:

```bash
make test-unit
make lint
make format-check
```

`make test-unit` mengecualikan tes yang ditandai `integration` atau `provider`. Pemilihan ini tidak menutup semua job CI atau menjamin isolasi jaringan.

Beberapa tes unit memulai server HTTP loopback dan soket multiprocessing lokal. Sandbox agen yang terbatas bisa menolak operasi itu. Pertahankan perintah yang gagal dan traceback, dan pakai lingkungan yang cukup diizinkan untuk pengulangan diagnostik. Laporkan hasil itu terpisah; subsesi yang lahir tidak membuat target penuh asli lulus. Lihat [pemeriksaan pendahuluan kontributor](docs/validation/CONTRIBUTOR_ONBOARDING.md).

Sebelum mengirim PR, [CONTRIBUTING.md](CONTRIBUTING.md#how-to-contribute) mensyaratkan `make test`. Itu menjalankan baik `test-unit` maupun `test-integration`; tes integrasi memanggil grafik penuh dan bisa mengirim isi tes ke penyedia LLM yang dikonfigurasi. Tinjau [konfigurasi penyedia](docs/DEVELOPMENT.md#10-environment-and-configuration) dan prasyarat kredensial atau layanan lokal sebelum menjalankannya:

```bash
make test
```

`make test-provider` membuat permintaan penyedia live dan mensyaratkan konfigurasi penyedia yang sesuai; lihat [tes penyedia live](docs/DEVELOPMENT.md#live-provider-tests). `make test-cov` menjalankan pemilihan yang sama difilter penanda seperti `test-unit`, dengan cakupan.

`make format` menerapkan perbaikan lint dan memformat berkas **di tempat**. Jalankan sebelum mengcommit bila ada perubahan yang diperlukan, tinjau perbedaan, lalu periksa lagi dengan `make lint` dan `make format-check`.

## Cara Kerjanya

SkillSpector memakai pipeline deteksi dua tahap:

### Tahap 1: Analisis Statis
- Pencocokan pola berbasis regex cepat di 11 analis statis
- Analisis perilaku berbasis AST mendeteksi pemanggilan berbahaya (exec, eval, subprocess, dsb.)
- Pencarian kerentanan hidup lewat OSV.dev untuk CVE dikenal dalam dependensi
- Memindai semua berkas yang lolos kriteria analis di skill
- Rekeller tinggi (menangkap sebagian besar masalah)
- Presisi sedang (ada temuan palsu)

Bundel OpenSSF Model Signing / DSSE tetap dalam analisis isi, terlepas dari nama. Analis statis dan LLM mengurai payload JSON, isi sertifikat/tanda tangan DER yang dibaca, dan semua bidang bungkus tak dikenal. Bidang biner yang diparse ketat diproyeksikan alih-alih diperlakukan sebagai base64 eksekusi; kanonik bytes tetap tersedia untuk YARA dan sidik jari. Enkode yang tak didukung (termasuk lingkungan tanpa dependensi opsional `cryptography`) mempertahankan bidang mentah dan menghasilkan peringatan analisis tidak lengkap yang eksplisit. Temuan dalam konten yang diurai menunjuk ke bundle asli dan menandai proyeksinya dalam bukti. None ini memverifikasi tanda tangan, rantai sertifikat, log transparansi, atau identitas penandatangan.

### Tahap 2: Analisis Semantik LLM (Opsional)
- Mengevaluasi konteks dan niat
- Temuan yang terkonfirmasi bisa memperoleh penjelasan dan kepercayaan lebih tinggi, tidak lebih rendah
- Setiap temuan deterministik tetap dalam laporan apakah model mengonfirmasinya, membantahkannya, atau tidak menanganinya
- Temuan yang ditelaah model tetapi tidak dikonfirmasi (bantah, kepercayaan rendah, atau tak ditangani) diberi tag `llm-unconfirmed` dalam keluaran JSON dan SARIF
- Temuan yang penelaahannya gagal tetap disimpan tanpa tag itu; `evidence.llm_review_outcome` membedakan `confirmed`, `disagreed`, `low-confidence`, `missing`, dan `failed` dalam JSON dan SARIF
- Hasil bergantung pada model dan konteks prompt yang dikonfigurasi; Tahap 2 tidak menggantikan temuan deterministik atau menjamin laju presisi tertentu

Prompt LLM termasuk pertahanan anti-jailbreak agar skill berbahaya tidak bisa memanipulasi analisis.

## Pencarian Kerentanan (SC4)

SC4 memakai API [OSV.dev](https://osv.dev) untuk memeriksa dependensi terhadap database kerentanan perangkat lunak open source lengkap — mencakup puluhan ribu pengumuman lintas PyPI dan npm.

- **Tanpa kunci API** — OSV.dev gratis dan tanpa otentikasi.
- **Kueri batch** — semua dependensi diperiksa dalam satu permintaan HTTP.
- **Fallback otomatis** — bila OSV.dev tak terjangkau (terisolasi/offline), daftar fallback kecil bawaan dipakai.
- **Penyimpanan cache** — hasil di-cache di-memori untuk 1 jam agar menghindari pemanggilan API berulang selama sesi.
- **Pipenv** — membaca tabel paket `Pipfile` dan paket langsung/transitif di `Pipfile.lock`, termasuk kategori pengembangan dan kustom. Versi ikat yang tepat bisa menemukan dependensi manifest tanpa ikatan. Entri malformasi dan sumber VCS/lokal yang tak didukung dilaporkan sebagai pemeriksaan dependensi tidak lengkap.

### Snapshot OSV offline

Set `SKILLSPECTOR_OSV_DB_PATH` ke direktori berisi [snapshot per-ekosistem OSV](https://google.github.io/osv-scanner/usage/offline-mode/#manual-database-download):

```text
/opt/osv-db/
├── PyPI/all.zip
└── npm/all.zip
```

Sediakan ekosistem yang kamu pemindai dan perbarui arsipnya di luar SkillSpector. Mount read-only berfungsi. Misalnya:

```sh
SKILLSPECTOR_OSV_DB_PATH=/opt/osv-db skillspector scan ./my-skill --no-llm --format json
```

Bila dikonfigurasi, SC4 hanya membaca snapshot lokal dan tidak pernah memanggil OSV.dev, meski arsip hilang atau tak dapat dipakai. Ia memeriksa versi eksak memakai pemilahan versi PyPI atau npm dan memakai ulang indeks tiap ekosistem dalam pemindaian. Laporan JSON mencantumkan sumber, ekosistem, ukuran arsip, dan waktu modifikasi berkas dalam `metadata.osv_lookup`. Waktu modifikasi berkas mencerminkan berkas lokal, yang bisa berbeda dari tanggal publikasi OSV.

Data yang hilang, malformasi, tak didukung, atau terpotong dilaporkan sebagai cakupan tidak lengkap. Ini mencakup arsip yang berisi catatan tetapi tanpa entri yang dikenali untuk ekosistem yang diminta, dan catatan dengan stempel waktu penarikan yang tak valid. Daftar bawaan dipakai untuk koordinat yang tidak diperiksa. Versi yang tak terpecahkan bisa menampilkan riwayat pengumuman dan tetap tidak diperiksa. Set `SKILLSPECTOR_OSV_TIMEOUT` untuk menyesuaikan waktu habis kueri, sesuai batas waktu bersama pemindaian. Setelan snapshot hanya mengendalikan SC4, independen dari penyedia LLM dan fitur lain yang mungkin memakai jaringan.

## Isi Dependensi npm Dikunci (opsional)

Gunakan `--inspect-dependencies` untuk memeriksa secara statis tarball npm publik eksak dari `package-lock.json` atau `npm-shrinkwrap.json` v2/v3, termasuk dependensi transitif, pengembangan, dan opsional yang dicatat:

```bash
skillspector scan ./my-skill --inspect-dependencies --no-llm --fail-on-incomplete
```

Arsip harus cocok dengan hash integritas SHA-512 yang terikat. Pekerja Linux yang bisa dibuang memeriksa berkas sumber yang didukung dan skrip npm yang diurai tanpa menginstal paket atau mengeksekusi kodenya. Temuan dependensi mencakup koordinat paket, digest artefak, dan lokasi sumber. Artefak yang hilang, sumber atau format tak didukung, isolasi yang tak tersedia, dan anggaran yang habis tetap tidak lengkap; `--fail-on-incomplete` mencegahnya lolos dari pemindaian. Laporan juga menampilkan saat pemeriksaan tidak diminta.

Versi pertama ini mendukung registry npm publik dan isolasi seccomp Linux x86-64/AArch64. Analisis dependensi tetap lokal dan memakai data eksfiltrasi, eskalasi hak istimewa, dan pola rantai pasok statis yang ada. Lihat [konten yang didukung, batas sumber daya, dan batas cakupan](docs/DEPENDENCY_CONTENT_INSPECTION.md).

## Model kepercayaan dan pertukaran data

SkillSpector adalah pertimbangan berlapis, bukan sandbox. Ketahui apa yang ia lakukan dan tidak lakukan sebelum mengandalkan itu:

- **Ia tidak pernah mengeksekusi skill yang dipindai.** Semua analisis statis (regex, AST Python, YARA) ditambah evaluasi LLM opsional atas isi berkas — kode skill tidak pernah dijalankan.
- **Analisis LLM mengirim isi berkas yang lolos kriteria analis ke penyedia yang dikonfigurasi.** Bila analisis LLM diaktifkan (default), isi berkas dikirim ke endpoint `SKILLSPECTOR_PROVIDER` aktif. Payload DSSE dan metadata penandatanganan yang dibaca disertakan. Gunakan `--no-llm` untuk menonaktifkan pengiriman model.
- **SC4 mengirim nama dependensi ke OSV.dev secara default.** Pemeriksaan rantai pasok menanyakan [OSV.dev](https://osv.dev) dengan nama dan versi paket yang dinyatakan skill, untuk mencari CVE dikenal. Ini fundamental pada pemeriksaan itu dan berjalan meski `--no-llm`. Ia mengirim koordinat dependensi (bukan isi berkas), tidak butuh kunci API, dan fallback ke daftar bawaan bila OSV.dev tak terjangkau. Konfigurasi `SKILLSPECTOR_OSV_DB_PATH` untuk menjaga kueri SC4 lokal.
- **Ia tidak meng-sandbox host.** SkillSpector menandai pola berbahaya *sebelum* kamu memasang skill; ia tidak mengandung atau mengisolasi skill yang kamu pilih untuk dipasang tetap.

## Keterbatasan

- **Konten non-Bahasa Inggris**: bisa melewatkan pola dalam bahasa lain
- **Serangan berbasis gambar**: tidak bisa menganalisis teks dalam gambar
- **Kode terencode/biner**: tidak bisa menganalisis konten yang dikompilasi atau terencode
- **Perilaku runtime**: hanya analisis statis, tanpa eksekusi dinamis
- **SC4 offline**: tanpa akses jaringan ke `api.osv.dev`, SC4 memakai daftar fallback statis kecil

## Latar Belakang Riset

Berdasarkan riset dari "Agent Skills in the Wild: An Empirical Study of Security Vulnerabilities at Scale" (Liu dkk., 2026):

- **Dataset**: 42.447 skill dari pasar besar; 31.132 dianalisis untuk persentase berikut
- **Rentan**: 26,1% subset yang dianalisis mengandung setidaknya satu kerentanan
- **Tingkat keparahan tinggi**: 5,2% subset yang dianalisis menunjukkan niat berbahaya yang probable
- **Temuan utama**: Skill yang punya skrip eksekusi 2,12× lebih rentan terhadap kerentanan

## Integrasi API Python

```python
from skillspector import graph
from skillspector.cleanup import cleanup_result

# Panggil alur kerja LangGraph
result = graph.invoke({
    "input_path": "/path/to/skill",
    "output_format": "json",   # terminal, json, markdown, atau sarif
    "use_llm": False,          # Set True untuk memakai penyedia LLM yang dikonfigurasi
})

try:
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Severity: {result['risk_severity']}")
    print(f"Recommendation: {result['risk_recommendation']}")

    for finding in result["filtered_findings"]:
        print(f"[{finding.severity}] {finding.rule_id}: {finding.message}")
finally:
    cleanup_result(result)
```

Grafik mengembalikan state Python, termasuk objek `Finding` dalam `filtered_findings`. Set `output_format` untuk memilih laporan yang dirender dalam `result["report_body"]`.

## Lisensi

Apache License 2.0 - lihat [LICENSE](LICENSE) untuk detail.

## Kontribusi

Laporkan kecurigaan kerentanan keamanan, termasuk kerentanan pada SkillSpector itu sendiri, secara pribadi ke NVIDIA PSIRT dengan mengikuti [SECURITY.md](SECURITY.md). Jangan melaporkannya lewat issue, pull request, atau Discussions GitHub.

Untuk kontribusi lain, mulai dengan issue dan ikuti [CONTRIBUTING.md](CONTRIBUTING.md). Rujuk issue di pull requestmu dan [tanda tangan setiap commit](CONTRIBUTING.md#commit-sign-off).

## Dukungan

- Untuk **memindai dan menafsirkan hasilnya**, mulai dari [pemindaian pertama](#basic-usage) dan gunakan [gerbang pemasangan](#recommended-gate-mapping) untuk otomasi.
- **Kerentanan keamanan**: ikuti [SECURITY.md](SECURITY.md) untuk melaporkan secara pribadi ke NVIDIA PSIRT. Jangan melaporkannya lewat issue, pull request, atau Discussions GitHub.
- **Issue**: [GitHub Issues](https://github.com/NVIDIA/skillspector/issues) untuk bug non-keamanan, temuan palsu, dan permintaan fitur. Gunakan reproduksi minimal dan tersanitasi.