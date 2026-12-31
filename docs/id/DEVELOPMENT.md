# Panduan Pengembangan Skillspector

Panduan ini membantu pengembang memahami, menjalankan, menguji, dan memperluas
alur kerja berbasis LangGraph milik skillspector.

---

## 1. Ikhtisar

**skillspector** adalah alur kerja LangGraph yang memindai direktori skill (atau zip)
dan menghasilkan laporan SARIF 2.1.0, skor risiko, dan keluaran terformat
(terminal, JSON, Markdown, atau SARIF). Ini adalah graf/otoritas untuk analisis keamanan
skill agen AI.

**Titik masuk** adalah:

- **CLI** — jalankan `skillspector scan <path-or-url>` (mendukung URL Git, URL berkas,
  .zip, berkas .md, atau direktori). Gunakan `--format terminal|json|markdown|sarif`,
  `--output FILE`, `--no-llm`. Lihat `skillspector --help`.
- **Server dev LangGraph** — jalankan `make langgraph-dev` untuk memulai server dev
  dan membuka **LangGraph Studio** di browser Anda. Di Studio Anda bisa melihat graf
  dan menjalankannya dengan input kustom (mis. `skill_path`, `output_format`, `use_llm`).
- **Programatik** — `from skillspector import graph` lalu panggil
  `graph.invoke(...)` atau `graph.stream(...)`.

Alur kerja menjalankan `resolve_input` → `build_context` → `inspect_dependencies` →
analisis paralel → `meta_analyzer` → `finalize_inspection_ledger` → `report`.
Pemanggil membersihkan `temp_dir_for_cleanup` setelah pemanggilan bila diset.

---

## 2. Persyaratan dan setup

Ikuti [setup pengembangan README](../README.id.md#setup) untuk prasyarat, kloning,
virtual environment, dan resep pemasangan dependensi yang kanonik.
Rentang Python yang didukung didefinisikan dalam [pyproject.toml](../pyproject.toml).
Semua target Makefile mengasumsikan virtual environment sudah dibuat dan diaktifkan.

Untuk mengamati alur kerja ini dengan agen coding, gunakan
[pemeriksaan onboarding kontributor](validation/CONTRIBUTOR_ONBOARDING.md), yang
mencatat hasil setup dan pemeriksaan terpisah dari validasi PR penuh.

- **Instalasi**: `make install` dan `make install-dev` memakai **uv** bila tersedia
  (`uv sync` / `uv sync --all-extras`), selain itu **pip**
  (`pip install -e .` / `pip install -e ".[dev]"`).
- **Lingkungan**: `.env` opsional di akar proyek. Server dev LangGraph memuatnya
  (lihat `langgraph.json` [../langgraph.json](../langgraph.json) `"env": ".env"`).
  Variabel kunci:
  - **`SKILLSPECTOR_PROVIDER`**: Memilih provider LLM aktif — `openai`,
    `anthropic`, `anthropic_proxy`, `bedrock`, `nv_build`, `ollama`, `azure_openai`,
    `openai_compatible`, `claude_cli`, `gemini_cli`, atau `opencode_cli`.
    Default `nv_build` bila belum diatur.
  - **Kredensial provider**: tergantung provider aktif. Provider host menggunakan
    variabel yang sesuai di [.env.example](../.env.example); provider Ollama dan CLI
    tidak memerlukan API key. Lihat [providers/](../src/skillspector/providers/).
  - **`OPENAI_BASE_URL`**: Timpani endpoint OpenAI (mis. menunjuk Ollama).
  - **`SKILLSPECTOR_MODEL`** mengubah default di [constants.py](../src/skillspector/constants.py).
    OpenAI default `gpt-6.1-sol`. Anthropic default `claude-opus-5-5` dengan
    `claude-sonnet-5-5` untuk `meta_analyzer`. Lihat [setelan provider](../README.id.md#llm-analysis)
    untuk kontrol sampling.
  - **`SKILLSPECTOR_TEMPERATURE`**: Suhu sampling opsional untuk provider host dari
    `0` sampai `1`. `gpt-6.1-sol` menolak setiap nilai eksplisit. Model Claude Opus 4.7
    dan sesudahnya, Sonnet 5, Fable 5, Mythos 5, dan Haiku 5 (mis.
    `claude-opus-5-5`, `claude-fable-5-1`, `claude-haiku-5-5`) hanya menerima `1.0`
    pada endpoint Anthropic native; jalur lain menolak setiap nilai eksplisit.
    Setelan yang tidak didukung pada slot LLM aktif menghentikan pindai sebelum analisis.
    Pindai statis melewati inisialisasi provider dan validasi kontrol.
  - **`SKILLSPECTOR_SEED`**: Bilagan bulat opsional untuk provider OpenAI-bersaing
    dan Azure OpenAI.

- **Pencatatan**: Pencatatan internal/operasional memakai modul `logging` standar.
  Keluaran untuk pengguna (badan laporan, galat, progres) memakai `console.print()` Rich.
  - **Env**: `SKILLSPECTOR_LOG_LEVEL` (DEBUG, INFO, WARNING, ERROR). Default `"WARNING"`
    (terdefinisi di [constants.py](../src/skillspector/constants.py)).
  - **CLI**: `--verbose` / `-V` menyetel pencatatan internal ke DEBUG untuk pemanggilan itu.
  - **Di kode**: `from skillspector.logging_config import get_logger; logger = get_logger(__name__)`.

---

## 3. Target Make

Semua target mengasumsikan virtual environment **sudah dibuat dan diaktifkan**.
Lihat [Makefile](../Makefile) untuk daftar lengkap.

| Target | Deskripsi |
|--------|-------------|
| `make help` | Tampilkan target yang tersedia |
| `make install` | Pasang paket dalam mode produksi |
| `make install-dev` | Pasang paket dengan dependensi pengembangan |
| `make langgraph-dev` | Jalankan server dev LangGraph (membuka Studio di `LANGGRAPH_STUDIO_URL`) |
| `make test-unit` | Seleksi uji awal: mengecualikan penanda `integration` dan `provider` |
| `make test-integration` | Uji integrasi graf penuh; dapat memanggil provider LLM yang dikonfigurasi |
| `make test` | Jalankan `test-unit` dan `test-integration` untuk validasi kontributor standar |
| `make test-provider` | Permintaan provider langsung; lihat [prasyarat uji provider](#live-provider-tests) |
| `make test-cov` | Seleksi penanda `test-unit` dengan cakupan (HTML + terminal) |
| `make test-ci` | Seleksi penanda `test-unit` dengan cakupan (XML + terminal) |
| `make lint` | Periksa lint dengan Ruff |
| `make format-check` | Periksa format tanpa mengedit berkas |
| `make format` | Terapkan perbaikan lint dan format Ruff secara langsung |
| `make clean` | Hapus artefak build dan berkas cache |
| `make build` | Bangun paket |

---

## 4. Arsitektur dan struktur graf

### State

[state.py](../src/skillspector/state.py) mendefinisikan **`SkillspectorState`**
(TypedDict, `total=False`). Bidang kunci:

| Bidang | Deskripsi |
|-------|-------------|
| `input_path` | Input mentah (URL, jalur zip, jalur berkas, atau direktori); dikonsumsi resolve_input |
| `skill_path` | Jalur direktori lokal yang telah resolusi (diatur resolve_input) |
| `temp_dir_for_cleanup` | Diatur resolve_input bila URL/zip/berkas telah resolusi; pemanggil harus membersihkan setelah invoke |
| `zip_bytes`, `mode` | Input zip opsional dan mode pindai |
| `components` | Daftar jalur berkas relatif dalam skill |
| `file_cache` | Peta jalur → isi berkas |
| `inspection_ledger` | Bukti terstruktur untuk berkas yang dikecualikan, dilewati, atau gagal selama analisis; dekode DSSE yang tidak didukung dicatat sebagai peristiwa parsial `oms_signature`; paket yang diproyeksi berhasil tetap ada dalam analisis tanpa pengecualian cakupan. |
| `ast_cache` | Peta jalur → representasi AST (untuk masa depan) |
| `manifest`, `previous_manifest` | Metadata skill yang telah di-parse (mis. dari SKILL.md) |
| `component_metadata` | Daftar dict: jalur, tipe, baris, executable, size_bytes (dari build_context) |
| `has_executable_scripts` | True bila ada komponen dengan ekstensi executable (mis. .py, .sh); dipakai untuk pengali risiko |
| `output_format` | Format laporan yang diminta: `terminal`, `json`, `markdown`, atau `sarif` |
| `report_body` | String laporan terformat (ditetapkan node report dari `output_format`) |
| `use_llm` | Bila False, meta_analyzer melewati LLM dan memakai cadangan (mis. untuk `--no-llm`) |
| `baseline` | `suppression.Baseline` yang dimuat (ditetapkan CLI/API dari `--baseline`); node report membuang temuan yang cocok sebelum pembobotan |
| `show_suppressed` | Bila True, temuan yang ditekan dasar dicantumkan di laporan (tetapi tetap dikeluarkan dari skor risiko) |
| `suppressed_findings` | Daftar `SuppressedFinding` (temuan + alasan) yang dihasilkan node report |
| `findings` | Semua temuan mentah dari analyzer (reducer: `operator.add`) |
| `filtered_findings` | Proyeksi kompatibilitas tahap laporan yang dipilih dari `effective_finding_ids` |
| `model_config` | ID model opsional per node (mis. default, meta_analyzer) |
| `risk_severity` | Banda severity dari skor risiko: LOW, MEDIUM, HIGH, CRITICAL |
| `risk_recommendation` | SAFE, CAUTION, atau DO_NOT_INSTALL (dari node report) |
| `sarif_report` | Dict SARIF 2.1.0 akhir |
| `risk_score` | Skor risiko numerik (0–100) |

### Graf

Graf dibangun di [graph.py](../src/skillspector/graph.py) melalui **`create_graph()`**
dan diexposed sebagai **`graph`** dari paket ([__init__.py](../src/skillspector/__init__.py)).

### Diagram alur

```mermaid
flowchart LR
  START --> resolve_input
  resolve_input --> build_context
  build_context --> inspect_dependencies
  inspect_dependencies --> analyzers
  subgraph analyzers [Analyzers — dijalankan paralel]
    static_all[static_*]
    behavioral[behavioral_*]
    mcp[mcp_*]
    semantic[semantic_*]
  end
  analyzers --> meta_analyzer
  meta_analyzer --> finalize_inspection_ledger
  finalize_inspection_ledger --> report
  report --> END
```

Graf menjalankan analyzer yang diaktifkan secara paralel setelah
`inspect_dependencies`. Hasil mereka berkumpul di `meta_analyzer`. Alur kerja kemudian
menyelesaikan cakupan inspeksi dan membangun laporan.

### Nodes

| Node | Peran | Sumber |
|------|------|--------|
| **resolve_input** | Mengonsumsi `input_path` atau `skill_path`; men-resolusi URL/zip/berkas melalui InputHandler; menetapkan `skill_path` dan (bila perlu) `temp_dir_for_cleanup` | [resolve_input.py](../src/skillspector/nodes/resolve_input.py) |
| **build_context** | Membaca `skill_path`, mengisi `components`, `file_cache`, `ast_cache`, `manifest`, `component_metadata`, `has_executable_scripts` | [build_context.py](../src/skillspector/nodes/build_context.py) |
| **inspect_dependencies** | Menjalankan inspeksi isi dependensi yang diminta sebelum fan-out analyzer. | [graph.py](../src/skillspector/graph.py) |
| **Analyzers** | Node yang terdeteksi mengembalikan `AnalyzerNodeResponse`. Reducer state menambahkan ke `findings`. | [registry analyzer](../src/skillspector/nodes/analyzers/__init__.py) |
| **meta_analyzer** | Filter/perkaya LLM per berkas atas `findings` kanonik; menerbitkan `effective_finding_ids` terurut untuk seleksi laporan. Satu panggilan LLM per berkas (atau per chunk untuk berkas besar); anggaran token dari `constants.py`; bergantung pada hasil cadangan bila `use_llm` False. | [meta_analyzer.py](../src/skillspector/nodes/meta_analyzer.py), [llm_analyzer_base.py](../src/skillspector/llm_analyzer_base.py) |
| **finalize_inspection_ledger** | Menyatukan bukti inspeksi untuk bidang cakupan dan eksekusi dalam laporan. | [finalize_inspection_ledger.py](../src/skillspector/nodes/finalize_inspection_ledger.py) |
| **report** | Menerapkan penekanan dasar (`state["baseline"]`), lalu membangun SARIF 2.1.0, menghitung `risk_score`, `risk_severity`, `risk_recommendation` dari temuan yang tidak ditekan; menulis `report_body` dari `output_format` (terminal/json/markdown/sarif) | [report.py](../src/skillspector/nodes/report.py) |

---

## 5. Tata letak paket

| Jalur | Tujuan |
|------|---------|
| **Root** | |
| `graph.py` | Membangun dan mengkompilasi alur kerja LangGraph |
| `state.py` | `SkillspectorState`, `AnalyzerNodeResponse`, `MetaAnalyzerResponse` |
| `models.py` | `Finding`, `AnalyzerFinding`, `Location`, `Severity`, `AnalyzerPlugin` |
| `constants.py` | Konfigurasi berbasis env: URL inferensi, model default, dict `MODELS`, anggaran token (`get_max_input_tokens`, `get_max_output_tokens`) |
| `llm_utils.py` | `chat_completion()` untuk OpenAI-bersaing / NVIDIA Inference API |
| `cli.py` | Aplikasi Typer: `scan` (dengan resolusi input, `--format`, `--no-llm`), `--version` |
| `input_handler.py` | Men-resolusi URL Git, URL berkas, .zip, berkas tunggal, atau direktori ke jalur direktori lokal |
| `suppression.py` | Penekanan dasar/false-positive: `Baseline`, `SuppressionRule`, `load_baseline`, `partition_findings`, `finding_fingerprint`, `build_baseline_dict`; sidik jari v2 persis memerlukan versi scanner dan `file_cache` sumber (lihat [SUPPRESSION.md](SUPPRESSION.md)) |
| `__init__.py` | Versi paket (dari pyproject.toml via `importlib.metadata`) |
| `sarif_models.py` | Model Pydantic SARIF 2.1.0 dan `validate_sarif_report()` |
| **nodes/** | |
| `build_context.py` | Node build-context |
| `llm_analyzer_base.py` | Analyzer LLM dasar dengan batching per berkas/chunk (`LLMAnalyzerBase`, `LLMMetaAnalyzer`, `Batch`) |
| `meta_analyzer.py` | Node meta-analyzer (memakai `LLMMetaAnalyzer` untuk panggilan LLM per berkas) |
| `report.py` | Node laporan |
| **nodes/analyzers/** | |
| `__init__.py` | Registry: `ANALYZER_NODE_IDS`, `ANALYZER_NODES` |
| `common.py` | Bantuan analyzer bersama (ekstraksi baris/konteks, resolusi nama AST) |
| `static_runner.py` | Menjalankan pola statis; mengonversi `AnalyzerFinding` → `Finding` |
| `pattern_defaults.py` | Metadata pola bersama (kategori, penjelasan, remediasi) |
| `static_yara.py` | Analyzer statis berbasis YARA |
| `osv_client.py` | Klien API OSV.dev untuk pencarian kerentanan langsung (SC4); kueri batch dengan kache dan cadangan |
| `static_patterns_*.py` | 14 analyzer berbasis pola (prompt_injection, data_exfiltration, anti_refusal, dll.) |
| `behavioral_ast.py` | Analyzer perilaku berbasis AST (AST1–AST8): mendeteksi exec, eval, subprocess, os.system, compile, impor dinamis/getattr, dan rantai eksekusi berbahaya |
| `behavioral_taint_tracking.py` | Analyzer perilaku pelacakan taint (TT1–TT5): analisis alur data sumber→sink atas AST Python |
| `mcp_least_privilege.py`, `mcp_tool_poisoning.py` | Analyzer MCP (LP1–LP4 least-privilege; TP1–TP4 tool poisoning) |
| `mcp_rug_pull.py` | Analyzer rug-pull MCP (RP1–RP3): mendeteksi perubahan manifen/definisi alat antara pindai |
| `semantic_security_discovery.py`, `semantic_developer_intent.py`, `semantic_quality_policy.py` | Analyzer semantik (LLM); menerbitkan temuan hanya bila `use_llm` diaktifkan |

---

## 6. Menjalankan alur kerja

### Server dev LangGraph (utama untuk pengembangan)

Menjalankan `make langgraph-dev` memulai server dev LangGraph dan membuka
**LangGraph Studio** di browser Anda (URL Studio dikonfigurasi lewat variabel
`LANGGRAPH_STUDIO_URL` di [Makefile](../Makefile); default LangSmith publik). Di
Studio Anda bisa:

- **Melihat graf** — Lihat alur kerja sebagai diagram: nodes (resolve_input,
  build_context, analyzers, meta_analyzer, report) dan edges. Berguna untuk memahami
  alur dan men-debug.
- **Menjalankan graf interaktif** — Pilih graf `skillspector_scan`, berikan input
  (mis. `{"input_path": "/path/to/your/skill"}` atau `{"skill_path": "/path/to/your/skill"}`),
  lalu jalankan run. Anda bisa memeriksa state setelah setiap langkah dan melihat
  `sarif_report` dan `risk_score` akhir.

**Setup**: [langgraph.json](../langgraph.json) mendefinisikan graf `skillspector_scan`
pada `./src/skillspector/graph.py:graph` dan memuat `.env`. Sediakan
**`input_path`** (URL, zip, berkas, atau direktori) atau **`skill_path`** (direktori lokal).
Bila graf men-resolusi URL/zip/berkas, ia menetapkan `temp_dir_for_cleanup`; pemanggil
sebaiknya membersihkan direktori itu setelah invoke.

### CLI

Setelah virtual environment dibuat/diaktifkan dan `make install-dev` (atau
`pip install -e ".[dev]"`) dijalankan, CLI **skillspector** tersedia:

```bash
skillspector scan ./my-skill/                    # keluaran terminal
skillspector scan ./my-skill/ --format json -o report.json
skillspector scan https://github.com/user/repo   # URL Git (meng-clone ke direktori sementara)
skillspector scan ./skill.zip --no-llm          # hanya analisis statis
skillspector --version
```

CLI meneruskan `input_path` ke graf. Node **resolve_input** (memakai
[input_handler.py](../src/skillspector/input_handler.py)) men-resolusi URL Git, URL
berkas, .zip, berkas .md tunggal, atau direktori ke direktori lokal dan menetapkan
`skill_path` (dan `temp_dir_for_cleanup` bila direktori sementara dibuat). CLI
membersihkan `temp_dir_for_cleanup` setelah invoke. Kode keluar 1 bila `risk_score` > 50;
kode keluar 2 pada galat. Lihat [Integrasi SkillSpector](../README.id.md#integrating-skillspector)
untuk kontrak kode keluar dan JSON lengkap.

Pindai URL Git menonaktifkan template Git untuk klone sementara sehingga template
lokal host tetap di luar pindai. Pindai direktori lokal memeriksa berkas yang sudah
ada di bawah jalur yang dipilih sesuai aturan pindai normal.

### Programatik

```python
from skillspector import graph

result = graph.invoke({
    "input_path": "/path/to/skill",  # atau gunakan "skill_path" untuk direktori lokal
    "output_format": "json",   # opsional: terminal, json, markdown, sarif (default sarif)
    "use_llm": True,           # opsional: False untuk melewati LLM di meta_analyzer
})
# Atau: graph.stream(...)
```

Kunci state opsional: `mode`, `model_config`, `output_format`, `use_llm`. Hasil laporan
akhir mencakup `findings` kanonik, `filtered_findings` terproyeksi laporan,
`sarif_report`, `risk_score`, `risk_severity`, `risk_recommendation`, dan `report_body`
(string terformat untuk `output_format` yang diminta).

---

## 7. Pengujian

- **Lokasi**:
  - [tests/unit/](../tests/unit/): `test_cli.py`, `test_input_handler.py`, `test_patterns.py`, `test_sarif.py`
  - [tests/integration/](../tests/integration/): `test_graph.py`, `test_graph_scanner.py`, `test_meta_analyzer_use_llm.py`
  - [tests/nodes/](../tests/nodes/): `test_build_context.py`, `test_resolve_input.py`, `test_report.py`, `test_llm_analyzer_base.py`
  - [tests/nodes/analyzers/](../tests/nodes/analyzers/): uji analyzer (`test_registry.py`, `test_static_patterns.py`)
- **Pemeriksaan awal**: `make test-unit`, `make lint`, dan `make format-check` setelah
  mengikuti [setup kanonik](../README.id.md#setup). Target unit mengecualikan uji
  berpenanda `integration` atau `provider`; seleksi itu bukan seluruh gerbang CI
  atau jaminan isolasi jaringan.
- **Pemeriksaan kontributor penuh**: `make test` menjalankan uji unit dan integrasi
  dan harus lulus untuk [alur kerja kontributor standar](../CONTRIBUTING.md#how-to-contribute).
  `make test-integration` memanggil graf penuh dan dapat mengirim konten uji ke provider
  LLM yang dikonfigurasi. Tinjau [prasyarat lingkungan dan provider](#2-prerequisites-and-setup)
  sebelum menjalankannya.
- **PR draf**: Bila Anda tidak dapat menjalankan uji integrasi, ikuti
  [jalur PR draf di CONTRIBUTING](../CONTRIBUTING.md#when-you-cannot-run-integration-tests).
  Ia menjelaskan pemeriksaan awal apa yang dijalankan, apa yang dicatat di PR, dan
  bagaimana maintainer memperoleh hasil sisanya sebelum penggabungan.
- **Cakupan dan pemeriksaan langsung**: `make test-cov` dan `make test-ci` memakai
  eksklusi penanda yang sama seperti `make test-unit`. `make test-provider` membuat
  permintaan langsung dan memerlukan [konfigurasi provider](#live-provider-tests).
- **Uji kunci**: [test_graph.py](../tests/integration/test_graph.py) memanggil graf
  dan mengasertakan `findings`, `sarif_report`, `risk_score`, `report_body`;
  [test_input_handler.py](../tests/unit/test_input_handler.py) mencakup resolusi
  direktori, zip, dan berkas tunggal; [test_resolve_input.py](../tests/nodes/test_resolve_input.py)
  mencakup node resolve_input; [test_build_context.py](../tests/nodes/test_build_context.py)
  mengasertakan `component_metadata` dan `has_executable_scripts`.

### Cakupan CI: GitHub publik dan GitLab internal

SkillSpector memakai workflow GitHub Actions publiknya sebagai gerbang kualitas yang
dapat dipakai kontributor dan menjalankan pipeline validasi tambahan di GitLab internal
NVIDIA. Dua pipeline ini sengaja berbagi pemeriksaan inti, masing-masing juga memiliki
pemeriksaan yang sesuai lingkungannya.

| Pemeriksaan | CI GitHub publik | CI GitLab internal |
|-----------|------------------|--------------------|
| Pemicu | Pull request ke `main` dan push ke `main` | Merge request ke `main` dan push ke cabang default |
| Runtime | Python 3.12 dengan `uv` pada runner Ubuntu host GitHub | Python 3.12 dengan `uv` dalam kontainer pada runner Kubernetes internal |
| Lint dan format | Cek lint dan format Ruff | Cek lint dan format Ruff yang sama |
| Uji unit | Uji non-integrasi, non-provider dengan cakupan | Himpunan uji unit yang sama dengan artefak cakupan Cobertura |
| Uji integrasi | Tidak dijalankan | Suite integrasi graf penuh; uji ini dapat memanggil provider LLM yang dikonfigurasi |
| Uji provider langsung | Tidak dijalankan | Uji manual opsional terhadap OpenAI, Anthropic, dan NVIDIA Build dengan kredensial CI yang disamarkan |
| Uji cek Docker | Dijalankan bila berkas terkait Docker/aplikasi berubah dan mengunggah laporan smoke | Dijalankan untuk kategori perubahan yang sama dengan Docker-in-Docker dan mempertahankan laporan smoke |
| Analisis statis | OpenSSF Scorecard berjalan di workflow publik terpisah | SonarQube berjalan setelah uji unit dan saat ini non-menghambat |
| Kebijakan kontribusi | Cek tanda tangan DCO pada pull request | Tidak ada job DCO terpisah |
| Tinjauan otomatis | Tidak ada job bot tinjauan yang didefinisikan dalam workflow | CodeRabbit terhubung melalui integrasi/webhook eksternal, bukan job runner |

Pipeline internal karena itu menambahkan cakupan untuk alur aplikasi penuh,
konektivitas provider langsung, dan analisis SonarQube. Pipeline cabang defaultnya
memeriksa ulang commit persis yang bergabung setelah merge. Uji provider langsung
bersifat manual sehingga hanya mengirim permintaan bila maintainer memilih menjalankannya;
kredensial yang hilang menghasilkan peringatan, sedangkan kredensial tidak valid atau
kegagalan provider gagal pada uji yang bersangkutan. SonarQube saat ini hanya
informasional dan tidak menghalangi merge request.

---

## 8. Model data

- **Finding** ([models.py](../src/skillspector/models.py)): `rule_id`, `message`, `severity`,
  `confidence`, `file`, `start_line`, `end_line`, `category`, `pattern`, `finding`,
  `explanation`, `remediation`, `code_snippet`, `intent`, `tags`, `context`,
  `matched_text`. Ini adalah tipe yang disimpan dalam state dan dipakai dalam keluaran
  laporan SARIF dan JSON.
- **AnalyzerFinding**: tipe untuk analitik dengan `Location` dan enum `Severity`.
  Konversi ke `Finding` melalui [static_runner.analyzer_finding_to_finding](../src/skillspector/nodes/analyzers/static_runner.py)
  (atau setara).
- **SARIF**: [sarif_models.py](../src/skillspector/sarif_models.py) menyediakan model Pydantic
  untuk SARIF 2.1.0. Node report membangun `SarifLog` dari temuan yang dipilih berdasarkan
  ID efektifnya.

---

## 9. Menambah atau memodifikasi node analyzer

### Mendaftarkan analyzer

1. Tambahkan modul Python langsung di bawah
   [`src/skillspector/nodes/analyzers/`](../src/skillspector/nodes/analyzers/).
   Ekspos `ANALYZER_ID` yang unik dan callable `node`. [registry](../src/skillspector/nodes/analyzers/__init__.py)
   mendeteksi modul-modul saudara ini dan membangun `ANALYZER_NODE_IDS` dan `ANALYZER_NODES`.
2. Bila modul mendefinisikan `is_available()`, [pembangunan graf](../src/skillspector/graph.py)
   memanggilnya dan melewati node bila mengembalikan false. Graf membungkus node
   yang diaktifkan dengan pengaman analyzer dan menghubungkannya antara
   `inspect_dependencies` dan `meta_analyzer`. Node semantik melaporkan ketersediaan
   provider selama pindai.
3. Untuk ID analyzer baru yang disengaja, perbarui `EXPECTED_ANALYZER_NODE_IDS` dalam
   [`test_registry.py`](../tests/nodes/analyzers/test_registry.py). Uji registry
   membandingkan seluruh himpunan ID yang diharapkan dan terdeteksi. Tambahkan uji
   perilaku yang terfokus dan jalankannya bersama dengan uji itu.

### Tanda tangan node

Gunakan `node(state: SkillspectorState) -> AnalyzerNodeResponse`. [tipe respons](../src/skillspector/state.py)
menuntut daftar `findings` dan mendefinisikan bidang opsional untuk bukti inspeksi,
status analyzer, dan ringkasan.

### Menelusuri analyzer yang ada

Modul [`structured_skill_roles`](../src/skillspector/nodes/analyzers/structured_skill_roles.py)
mengekspos ID dan node yang membaca konteks skill terstruktur yang telah divalidasi.
Registry mendeteksinya, dan graf menjalankannya setelah inspeksi dependensi.
Bila konteks terstruktur ada, ia mengembalikan ringkasan laporan SSR-1 dan daftar
temuan kosong. [uji perilaku](../tests/nodes/analyzers/test_structured_skill_roles.py)
memakai fixture lokal kecil dan memeriksa ringkasan tanpa kredensial model.

Dari akar repositori setelah mengaktifkan lingkungan pengembangan, jalankan uji
perilaku dan registry bersama-sama.

```bash
python -m pytest tests/nodes/analyzers/test_registry.py tests/nodes/analyzers/test_structured_skill_roles.py
```

### Analyzer pola statis

Untuk perubahan pada pola statis yang ada, mulailah di modul analitiknya dan tambahkan
uji terfokus. Tanda tangan callback dasar adalah
`analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]`.
[analitik penanganan keluaran](../src/skillspector/nodes/analyzers/static_patterns_output_handling.py)
menunjukkan bagaimana node memanggil
[`run_static_patterns_with_ledger`](../src/skillspector/nodes/analyzers/static_runner.py)
untuk mengembalikan temuan dan bukti inspeksi. Gunakan
[default pola](../src/skillspector/nodes/analyzers/pattern_defaults.py) untuk kategori
dan remediasi.

---

## 10. Lingkungan dan konfigurasi

### .env

Salin [.env.example](../.env.example) ke `.env` di akar proyek dan set nilai sesuai
kebutuhan. Server dev LangGraph memuat `.env` (lihat [langgraph.json](../langgraph.json)).

| Variabel | Deskripsi | Contoh |
|----------|-------------|---------|
| `SKILLSPECTOR_PROVIDER` | Provider LLM aktif: `openai` \| `anthropic` \| `anthropic_proxy` \| `bedrock` \| `nv_build` \| `ollama` \| `azure_openai` \| `openai_compatible` \| `claude_cli` \| `gemini_cli` \| `opencode_cli`. Default `nv_build`. | `claude_cli` |
| `NVIDIA_INFERENCE_KEY` | Kredensial untuk `nv_build`. | `nvapi-...` |
| `OPENAI_API_KEY` | Kredensial untuk `SKILLSPECTOR_PROVIDER=openai`. Juga jalur cadangan tingkat-2 untuk provider non-OpenAI. | `sk-...` |
| `OPENAI_BASE_URL` | Timpani endpoint OpenAI (mis. menunjuk Ollama). | `http://localhost:11434/v1` |
| `SKILLSPECTOR_REASONING_EFFORT` | Setelan upaya penalaran opsional yang bergantung provider/model. Nilai tidak kosong di-trim dan diteruskan apa adanya. Bila belum diatur atau kosong, SkillSpector mengirim `high` untuk `nv_build` dengan `z-ai/glm-5.3-flash`; kombinasi provider/model lain mempertahankan default endpointnya. `gpt-6.1-sol` hanya menerima `low`, `medium`, `high`, `xhigh`, atau `max`; nilai lain menghentikan pindai sebelum analisis (kode keluar 2). | `high` |
| `SKILLSPECTOR_OUTPUT_LANGUAGE` | Label bahasa opsional singkat satu baris (huruf, angka, spasi, `_`, atau `-`; maksimum 64 karakter) untuk teks temuan LLM yang dapat dibaca manusia. ID aturan, nilai severity, jalur, kode, dan nilai lain yang dapat dibaca mesin tetap tidak berubah. Nilai belum diatur, kosong, atau tidak valid mempertahankan bahasa keluaran default. | `Japanese` |
| `SKILLSPECTOR_TEMPERATURE` | Suhu sampling opsional dari `0` sampai `1` untuk provider host. Belum diatur atau kosong mempertahankan default provider. Nilai lebih rendah mengurangi variasi tetapi tidak menjamin keluaran identik. `gpt-6.1-sol` menolak setiap nilai eksplisit. Model Claude Opus 4.7 dan sesudahnya, Sonnet 5, Fable 5, Mythos 5, dan Haiku 5 (mis. `claude-opus-5-5`, `claude-fable-5-1`, `claude-haiku-5-5`) menerima `1.0` pada endpoint Anthropic native saja ([aturan kompatibilitas API](https://platform.claude.com/docs/en/api/messages/create)). Setelan yang tidak didukung pada slot LLM aktif menghentikan pindai sebelum analisis (kode keluar 2); pindai statis melewati inisialisasi provider dan pemeriksaan ini. Biarkan kosong untuk mempertahankan default endpoint model default. | `0` |
| `SKILLSPECTOR_SEED` | Benih sampling bulat opsional untuk provider OpenAI-bersaing dan Azure OpenAI. Dukungan provider/model bersifat best-effort; provider CLI mengabaikannya. | `42` |
| `ANTHROPIC_API_KEY` | Kredensial untuk `SKILLSPECTOR_PROVIDER=anthropic`. | `sk-ant-...` |
| `OLLAMA_BASE_URL` | Timpani endpoint Ollama opsional. | `http://localhost:11434/v1` |
| `AZURE_OPENAI_API_KEY` | Kredensial untuk `SKILLSPECTOR_PROVIDER=azure_openai`. | `...` |
| `AZURE_OPENAI_ENDPOINT` | Endpoint sumber Azure. | `https://example.openai.azure.com/` |
| `SKILLSPECTOR_COMPAT_API_KEY` | Kredensial untuk `SKILLSPECTOR_PROVIDER=openai_compatible`. | `...` |
| `SKILLSPECTOR_COMPAT_BASE_URL` | URL dasar endpoint OpenAI-bersaing. | `https://api.groq.com/openai/v1` |
| `SKILLSPECTOR_COMPAT_HEADERS` | Objek JSON opsional dengan nama dan nilai header string untuk `openai_compatible`. Berlaku untuk permintaan sinkron dan asinkron; belum diatur atau kosong menambahkan tanpa header. Konfigurasi tidak valid ditolak tanpa membuka nilai header. Bisa berisi kunci API gateway, perlakukan sebagai rahasia. | `{"X-Tenant-ID":"my-tenant","X-API-Key":"gateway-key"}` |
| `SKILLSPECTOR_MODEL` | Timpani model default bundel provider aktif (lihat [README.md](../README.md) untuk default per-provider). Provider CLI meneruskannya sebagai `--model`. | `gpt-5.2` |

> **Provider dinonaktifkan:** `codex_cli` tetap terdaftar untuk kompatibilitas tetapi
> menolak inferensi sampai kebijakan tanpa alat yang lengkap diverifikasi.

> **Provider CLI** (`claude_cli`, `gemini_cli`, `opencode_cli`): tidak perlu variabel
> env kredensial. Otentikasi dikelola oleh sesi agen CLI itu sendiri. Subprosesnya
> sangat terisolasi — lihat [providers/_agent_cli.py](../src/skillspector/providers/_agent_cli.py).

### Uji provider langsung

Job CI manual `test-provider` dan target lokal `make test-provider` melakukan permintaan
langsung terhadap endpoint default provider. Kunci provider yang hilang mencetak baris
`WARNING:` sebelum pytest dijalankan dan melewati provider tersebut. Di CI, kunci yang
hilang juga membuat job manual keluar dengan kode peringatan yang dikonfigurasi agar
GitLab menampilkan jobnya sebagai lulus dengan peringatan; bila kunci ada tetapi tidak
valid, atau permintaan provider gagal, uji yang bersangkutan gagal.

| Perintah | Variabel env wajib | URL default | Timpani model opsional |
|---------|------------------|-------------|-------------------------|
| `make test-provider openai` | `OPENAI_API_KEY` | `https://api.openai.com/v1` | `SKILLSPECTOR_OPENAI_TEST_MODEL` |
| `make test-provider anthropic` | `ANTHROPIC_API_KEY` | `https://api.anthropic.com` | `SKILLSPECTOR_ANTHROPIC_TEST_MODEL` |
| `make test-provider nv_build` | `NVIDIA_INFERENCE_KEY` | `https://integrate.api.nvidia.com/v1` | `SKILLSPECTOR_NV_BUILD_TEST_MODEL` |
| `make test-provider gemini` | `GOOGLE_CLOUD_PROJECT` | `https://aiplatform.googleapis.com/v1/...` | `SKILLSPECTOR_GEMINI_TEST_MODEL` |
| `make test-provider` | Kunci provider mana saja/semua di atas | Semua URL default provider di atas | Timpani model provider mana saja/sesuai kebutuhan di atas |

Variabel env URL dasar tidak diperlukan untuk uji provider langsung; uji sengaja
memakai default provider.

### Konstanta, anggaran token, dan LLM

- **Konstanta** ([constants.py](../src/skillspector/constants.py)): `_SKILLSPECTOR_DEFAULT_MODEL`,
  `MODEL_CONFIG` (pemilihan model per node), `MAX_INPUT_TOKENS_PCT` (0.75),
  `DEFAULT_CONTEXT_LENGTH` (cadangan 128k).
  - **`get_max_input_tokens(model)`** — anggaran input per permintaan LLM (75% jendela
    konteks yang telah resolusi).
  - **`get_max_output_tokens(model)`** — anggaran keluaran per permintaan LLM (minimum
    25% konteks, batas `max_output_tokens` registry bila diset).
  - Anggaran overhead batch dihitung per-prompt melalui `estimate_tokens(base_prompt)`
    alih-alih konstanta tetap.
- **Provider** ([providers/](../src/skillspector/providers/)): resolver kredensial +
  anggaran token yang dapat diselipkan. Setiap provider adalah subpaket dengan
  `provider.py` sendiri dan `model_registry.yaml` bundel; [registry.py](../src/skillspector/providers/registry.py)
  mengekspos utilitas `lookup_context_length` / `lookup_max_output_tokens` yang
  dipanggil provider langsung. Provider aktif dipilih oleh `SKILLSPECTOR_PROVIDER`
  (default: `nv_build`):
  - `nv_build/` — build.nvidia.com (HTTP, `NVIDIA_INFERENCE_KEY`)
  - `openai/` — api.openai.com atau URL OpenAI-bersaing apa pun (`OPENAI_API_KEY`)
  - `anthropic/` — api.anthropic.com (`ANTHROPIC_API_KEY`)
  - `anthropic_proxy/` — proxy bergaya Vertex (`ANTHROPIC_PROXY_API_KEY`, `ANTHROPIC_PROXY_ENDPOINT_URL`)
  - `bedrock/` — AWS Bedrock Runtime (rantai kredensial boto3 standar)
  - `gemini/` — endpoint OpenAI-bersaing Gemini Google Cloud (`GOOGLE_CLOUD_PROJECT`, ADC / Workload Identity)
  - `ollama/` — endpoint OpenAI-bersaing Ollama lokal (tanpa API key)
  - `azure_openai/` — Layanan Azure OpenAI (`AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT`)
  - `openai_compatible/` — endpoint kompatibel generik (`SKILLSPECTOR_COMPAT_API_KEY`, `SKILLSPECTOR_COMPAT_BASE_URL`)
  - `claude_cli/` — **biner `claude` lokal; tanpa API key**. Memakai sesi otentikasi
    sendiri CLI (`claude auth login`). Set `SKILLSPECTOR_PROVIDER=claude_cli`.
  - `codex_cli/` — **terdaftar tetapi dinonaktifkan**. Sandbox baca-only-nya mengizinkan
    pembacaan berkas host. Pilih provider API HTTP atau provider CLI lain yang didukung
    untuk analisis LLM.
  - `gemini_cli/` — **biner `gemini` lokal; tanpa API key**. Memakai sesi otentikasi
    sendiri CLI. Set `SKILLSPECTOR_PROVIDER=gemini_cli`.
  - `opencode_cli/` — **biner `opencode` (terverifikasi 1.18.31–1.18.35, 1.19.0–1.19.4);
    tanpa API key**. Memakai sesi otentikasi sendiri CLI (`opencode auth login`) dan
    gagal ditutup pada setiap versi runtime lain, termasuk pra-rilis, karena kebijakan
    deny-all terverifikasi terhadap rilis persis tersebut. Set `SKILLSPECTOR_PROVIDER=opencode_cli`.

  Provider CLI (`claude_cli`, `gemini_cli`, `opencode_cli`) mengimplementasikan antarmuka
  opsional `AgentCLICapable` (`is_available()` + `complete()`) yang didefinisikan dalam
  [providers/base.py](../src/skillspector/providers/base.py). `has_cli_capability(provider)`
  mendeteksinya saat runtime. Seluruh panggilan subproses melewati bantuan yang diperketat
  [providers/_agent_cli.py](../src/skillspector/providers/_agent_cli.py) yang
  menegakkan: tanpa shell (`shell=False`), konten tidak terpercaya hanya melalui stdin,
  penghapusan kapasitas (alat dinonaktifkan / diisolasi), pembersihan lingkungan
  (tanpa kredensial API diteruskan), batas waktu per panggilan, dan penanganan galat
  yang gagal ditutup.

- **Panggilan LLM** ([llm_utils.py](../src/skillspector/llm_utils.py)): **`get_chat_model()`**
  dan **`chat_completion()`** memblokir berdasarkan provider aktif:
  - **Provider HTTP**: menyelesaikan kredensial dalam dua tingkat — provider aktif
    (`NVIDIA_INFERENCE_KEY` / `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` → endpoint) —
    terhadap endpoint OpenAI-bersaing apa pun. `max_tokens` terikat otomatis ke
    `get_max_output_tokens(model)` dari `model_info`.
  - **Provider CLI** (`claude_cli`, `gemini_cli`, `opencode_cli`): `get_chat_model()`
    mengembalikan adapter `AgentCLIChatModel` berbasis `provider.complete()`, sehingga
    pemanggilan `.invoke()` / `.with_structured_output(schema).invoke()` analitik
    berjalan tanpa API key (keluaran terstruktur dihasilkan dengan meminta JSON, lalu
    divalidasi Pydantic). `chat_completion()` juga merutekan lewat `get_chat_model()`.
    `is_llm_available()` memanggil `provider.is_available()` alih-alih penyelesaian kredensial.
- **Dasar analyzer LLM** ([llm_analyzer_base.py](../src/skillspector/llm_analyzer_base.py)):
  `LLMAnalyzerBase` menyediakan batching per berkas/chunk, pengambilan potongan yang
  sadar anggaran token, dan loop run untuk semua analyzer berbasis LLM. `LLMMetaAnalyzer`
  mengembangkannya untuk filter/perkaya (node meta_analyzer). Analyzer semantik masa
  depan mengembangkan `LLMAnalyzerBase` untuk mode penemuan.

---

## 11. Lint dan format

- **Format**: `make format` — terapkan perbaikan lint dan format Ruff secara langsung.
- **Periksa format**: `make format-check` — periksa format tanpa mengedit berkas.
- **Lint**: `make lint` — cek Ruff.
- **Konfigurasi**: [pyproject.toml](../pyproject.toml) (Ruff line-length 100, target Python 3.12).

---

## 12. Referensi cepat

| Tugas | Perintah atau tindakan |
|------|-------------------|
| **Memulai** | Ikuti [setup pengembangan README](../README.id.md#setup). Aktifkan ulang virtual environment di setiap terminal baru. |
| **Menjalankan alur kerja** | `skillspector scan <path>` untuk CLI; `make langgraph-dev` untuk LangGraph Studio; atau `graph.invoke({"input_path": "...", "output_format": "json"})` (atau `skill_path`) secara programatik |
| **Menambah analyzer** | Ikuti [Mendaftarkan analyzer](#registering-an-analyzer) dan jalankan uji perilaku serta registry yang terfokus. |
| **Pemeriksaan awal** | `make test-unit`, `make lint`, `make format-check`; lihat [Pengujian](#7-testing) untuk cakupan |
| **Uji kontributor penuh** | Lihat [Pengujian](#7-testing) untuk `make test`, prasyarat provider, dan jalur PR draf |

### Asal input laporan

Resolver menyimpan metadata `input_origin` yang disanitasi terpisah dari
`skill_path` (akar pindai lokal). JSON menampilkannya sebagai `skill.origin`; SARIF
menampilkannya sebagai `runs[].properties.inputOrigin`. Keduanya berisi `source` dan
`type` (`directory`, `file`, `zip`, `url`, atau `git`). Terminal dan Markdown menampilkan
metadata yang sama. Laporan yang dirender MCP memasukkannya; respons MCP yang ringkas
menghilangkan laporan itu seperti biasa. Ejaan input lokal, termasuk jalur relatif dan
spasi, dipertahankan. Userinfo URL, seluruh query dan fragmen dihilangkan. Input
bergaya scp Git dirender sebagai URL SSH tanpa kredensial. Ini merekam asal pengambilalihan,
bukan digest isi atau revisi yang telah resolusi. Sumber direktori kerja yang ada,
lokasi temuan, provenance bertingkat, dan pembersihan mempertahankan maknanya.