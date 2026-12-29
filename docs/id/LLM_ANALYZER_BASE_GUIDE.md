# LLM Analyzer Base: Panduan Developer

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../LLM_ANALYZER_BASE_GUIDE.md)

Cara membangun node analyzer yang didukung LLM menggunakan `LLMAnalyzerBase`.

## Ikhtisar

`LLMAnalyzerBase` (di `src/skillspector/llm_analyzer_base.py`) adalah run-loop
yang dapat digunakan ulang untuk analisis berbasis LLM. Kelas ini menangani:

- **Eksekusi paralel**: `arun_batches()` menjalankan semua panggilan LLM secara
  bersamaan melalui `asyncio.gather`, dengan semaphore yang dapat dikonfigurasi
  untuk rate limiting. Batch lintas file dan lintas chunk diparalelkan dalam satu
  panggilan gather.
- **Token budgeting**: file di-batch sesuai jendela input model
- **Chunking**: file yang terlalu besar dipecah dengan overlap baris agar tidak
  ada yang hilang
- **Prompt bernomor baris**: LLM melihat prefiks `L01:`, `L02:` dan melaporkan
  nilai `start_line` yang akurat
- **Structured output**: respons divalidasi melalui `with_structured_output`
  dari LangChain dan skema Pydantic
- **Konversi finding**: objek `LLMFinding` dikonversi langsung ke dataclass
  `Finding` pada graph state
- **Default precision-over-recall**: `BASE_ANALYSIS_PROMPT` menambahkan panduan
  output yang menginstruksikan LLM untuk lebih memilih finding kosong daripada
  false positive. Ini berlaku otomatis untuk semua analyzer yang menggunakan
  `build_prompt()` default. Subclass yang menimpa `build_prompt()` (misalnya
  meta-analyzer) mengatur instruksi outputnya sendiri.

Analyzer mode discovery hanya perlu menyediakan **prompt string**. Semua hal
lain (batching, pemformatan prompt, pemanggilan LLM paralel, parsing, dan
pembuatan Finding) disediakan oleh base class.

---

## Quick Start: Analyzer Minimal

```python
"""Semantic security discovery analyzer node."""

from __future__ import annotations

from skillspector.constants import _SKILLSPECTOR_DEFAULT_MODEL
from skillspector.llm_analyzer_base import LLMAnalyzerBase
from skillspector.logging_config import get_logger
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

ANALYZER_ID = "semantic_security_discovery"
logger = get_logger(__name__)

ANALYZER_PROMPT = """\
You are a security analyst reviewing an AI agent skill.

Look for:
- Hardcoded credentials or API keys
- Shell injection (subprocess with shell=True, os.system)
- Data exfiltration (HTTP calls sending environment variables)
- Insecure file operations (writing to /etc, reading SSH keys)

Use rule IDs prefixed with "SSD-" (e.g. SSD-001, SSD-002).
"""


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Discover security findings via LLM analysis."""
    if state.get("use_llm", True) is False:
        return {"findings": []}

    file_cache: dict[str, str] = state.get("file_cache") or {}
    files = sorted(file_cache.keys())
    if not files:
        return {"findings": []}

    model_config = state.get("model_config") or {}
    model = (
        model_config.get(ANALYZER_ID) or model_config.get("default") or _SKILLSPECTOR_DEFAULT_MODEL
    )

    try:
        import asyncio

        analyzer = LLMAnalyzerBase(base_prompt=ANALYZER_PROMPT, model=model)
        batches = analyzer.get_batches(files, file_cache)
        results = asyncio.run(analyzer.arun_batches(batches))
        findings = analyzer.collect_findings(results)
        logger.info("%s: %d findings", ANALYZER_ID, len(findings))
        return {"findings": findings}
    except ValueError:
        raise
    except Exception as e:
        logger.warning("%s failed: %s", ANALYZER_ID, e)
        return {"findings": []}
```

Itu saja. Node memanggil `asyncio.run(analyzer.arun_batches())` untuk menjalankan
semua panggilan LLM secara paralel sekaligus tetap kompatibel dengan
`graph.invoke()` (sync). Base class menyediakan `build_prompt`,
`parse_response`, `arun_batches`, dan `collect_findings` tanpa konfigurasi
tambahan.

> **Catatan:** Metode sinkron `run_batches()` juga tersedia untuk kompatibilitas
> mundur, tetapi `arun_batches()` adalah jalur yang direkomendasikan untuk semua
> analyzer baru. Untuk node `async def` (digunakan dengan `graph.ainvoke()`),
> panggil `await analyzer.arun_batches()` secara langsung alih-alih membungkusnya
> dengan `asyncio.run()`.

---

## Yang Dilihat LLM

Untuk file `config.py` dengan 8 baris, `build_prompt` default menghasilkan:

```
You are a security analyst reviewing an AI agent skill.

Look for:
- Hardcoded credentials or API keys
...

Analyze the following skill file for security issues matching the criteria above.
Reference line numbers (shown as L-prefixes) when reporting findings.

## File: config.py
```
L1: import os
L2:
L3: API_KEY = os.environ["API_KEY"]  # was hardcoded — the LLM would flag this
L4: DB_HOST = "db.example.test"
L5:
L6: def get_connection():
L7:     return connect(DB_HOST, api_key=API_KEY)
L8:
```
```

Untuk file yang di-chunk (misalnya baris 100-200 dari file besar):

```
## File: big_skill.py (lines 100–200)
```
L100: def dangerous_function():
L101:     os.system(user_input)
...
```

Structured output LLM (`LLMFinding.start_line`) dipetakan langsung ke nomor baris
ini.

---

## Yang Dikembalikan LLM

`response_schema` default adalah `LLMAnalysisResult`, yang diisi LLM melalui
`with_structured_output`:

```python
class LLMFinding(BaseModel):
    rule_id: str          # e.g. "SSD-001"
    message: str          # "Hardcoded API key"
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    start_line: int       # references L-prefixed line numbers
    end_line: int | None  # optional range
    confidence: float     # 0.0–1.0
    explanation: str      # why this is a finding
    remediation: str      # how to fix it

class LLMAnalysisResult(BaseModel):
    findings: list[LLMFinding]
```

Setiap `LLMFinding` dikonversi ke `Finding` pada graph state melalui
`to_finding(file)`:

```python
finding = llm_finding.to_finding("config.py")
# Finding(rule_id="SSD-001", message="Hardcoded API key",
#         severity="HIGH", file="config.py", start_line=3, ...)
```

---

## Alur Data

Pipeline untuk analyzer mode discovery:

```
State (file_cache, model_config)
  │
  ▼
get_batches(files, file_cache)
  │  splits oversized files into token-budget chunks
  ▼
[Batch, Batch, ...]           ← one per file (or per chunk)
  │
  ▼
await arun_batches(batches)
  │  asyncio.gather (parallel, up to max_concurrency):
  │    build_prompt(batch)    ← numbers lines, wraps with analyzer prompt
  │    _structured_llm.ainvoke(prompt)  ← async LangChain structured output
  │    parse_response(result, batch)    ← LLMFinding → Finding via to_finding()
  ▼
[(Batch, [Finding, ...]), ...]
  │
  ▼
collect_findings(results)
  │  flattens all batches
  ▼
list[Finding]  →  return {"findings": findings}
```

---

## Default Precision-Over-Recall

`BASE_ANALYSIS_PROMPT` menambahkan panduan output setelah konten file yang
menginstruksikan LLM untuk:

1. **Memilih finding kosong**: sebagian besar file bersih; daftar kosong adalah
   hal yang diharapkan.
2. **Menghindari false positive**: lebih baik melewatkan edge case daripada
   melaporkan masalah yang spekulatif.
3. **Bersikap presisi**: hanya laporkan masalah nyata yang diyakini analyzer.

Panduan ini berlaku otomatis untuk setiap analyzer yang menggunakan
`build_prompt()` default. Prompt analyzer individual **tidak perlu mengulang**
instruksi ini karena diwarisi dari templat dasar.

Analyzer yang menimpa `build_prompt()` (misalnya `LLMMetaAnalyzer`) bertanggung
jawab atas instruksi outputnya sendiri dan tidak terpengaruh.

Jika analyzer di masa depan secara khusus membutuhkan perilaku high-recall
(tandai semuanya, filter belakangan), ia harus menimpa `build_prompt()` dan
menghilangkan panduan tersebut.

---

## Titik Kustomisasi

### Hanya Prompt Kustom (Paling Umum)

Cukup berikan string `base_prompt` yang berbeda. `build_prompt` default akan
membungkusnya dengan konten file bernomor baris secara otomatis.

```python
analyzer = LLMAnalyzerBase(
    base_prompt="Look for prompt injection patterns...",
    model=model,
)
```

### Tata Letak Prompt Kustom

Timpa `build_prompt` untuk mengendalikan persis apa yang dilihat LLM.
Meta-analyzer melakukan ini untuk menyuntikkan metadata dan static finding:

```python
class MyAnalyzer(LLMAnalyzerBase):
    def build_prompt(self, batch: Batch, **kwargs: object) -> str:
        context = kwargs.get("extra_context", "")
        numbered = number_lines(batch.content, batch.start_line)
        return f"""{self.base_prompt}

## Context
{context}

## {batch.file_label}
```
{numbered}
```"""
```

### Skema Respons Kustom

Timpa `response_schema` dengan model Pydantic yang berbeda dan implementasikan
`parse_response`. Inilah yang dilakukan meta-analyzer:

```python
from pydantic import BaseModel, Field
from typing import Literal

class MyFinding(BaseModel):
    pattern: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    line: int
    reason: str

class MyResult(BaseModel):
    findings: list[MyFinding]

class MyAnalyzer(LLMAnalyzerBase):
    response_schema = MyResult

    def parse_response(self, response: MyResult, batch: Batch) -> list[Finding]:
        return [
            Finding(
                rule_id=f.pattern,
                message=f.reason,
                severity=f.severity,
                file=batch.file_path,
                start_line=f.line,
            )
            for f in response.findings
        ]
```

### Overhead Token untuk Konten Prompt Tambahan

Jika prompt Anda menyertakan konten dengan panjang variabel (seperti finding
yang sudah ada), timpa `_estimate_extra_overhead` agar chunker menyisihkan ruang
yang cukup:

```python
class MyAnalyzer(LLMAnalyzerBase):
    def _estimate_extra_overhead(self, findings: list[Finding]) -> int:
        if not findings:
            return 0
        text = format_my_findings(findings)
        return estimate_tokens(text)
```

---

## Kelas dan Fungsi Utama

| Nama | Lokasi | Tujuan |
|------|--------|--------|
| `LLMAnalyzerBase` | `llm_analyzer_base.py` | Base class: batching, prompting, panggilan LLM, parsing |
| `arun_batches()` | `llm_analyzer_base.py` | Eksekusi batch paralel asinkron dengan semaphore konkurensi (direkomendasikan) |
| `run_batches()` | `llm_analyzer_base.py` | Eksekusi batch sekuensial sinkron (kompatibilitas mundur) |
| `LLMFinding` | `llm_analyzer_base.py` | Skema Pydantic default untuk finding yang ditemukan |
| `LLMAnalysisResult` | `llm_analyzer_base.py` | Pembungkus structured output default (`list[LLMFinding]`) |
| `Batch` | `llm_analyzer_base.py` | Dataclass: satu file (atau chunk) pekerjaan |
| `number_lines()` | `llm_analyzer_base.py` | Memberi prefiks konten dengan nomor baris `L01:`, `L02:` |
| `BASE_ANALYSIS_PROMPT` | `llm_analyzer_base.py` | Templat yang membungkus prompt analyzer + konten bernomor + panduan output precision-over-recall |
| `estimate_tokens()` | `llm_analyzer_base.py` | Perkiraan jumlah token (chars / 4) |
| `get_chat_model()` | `llm_utils.py` | Mengembalikan instance `ChatOpenAI` yang terkonfigurasi |
| `Finding` | `models.py` | Dataclass finding pada graph state |
| `AnalyzerNodeResponse` | `state.py` | TypedDict: `{"findings": list[Finding]}` |

---

## Implementasi yang Sudah Ada

### Meta-Analyzer (`LLMMetaAnalyzer`)

Meta-analyzer menggunakan `LLMAnalyzerBase` dalam **mode filter/enrich**: ia
mengevaluasi static finding yang *sudah ada* alih-alih menemukan yang baru:

- Menimpa `response_schema` dengan `MetaAnalyzerResult` (memiliki `pattern_id`,
  `is_vulnerability`, `intent`, `impact`)
- Menimpa `build_prompt` untuk menyertakan metadata dan teks static finding
- Menimpa `parse_response` untuk mengembalikan dict (bukan objek `Finding`)
- Menambahkan `apply_filter` untuk mencocokkan hasil LLM kembali ke data asli
  berdasarkan `(file, rule_id)`

### Analyzer Semantik

Ini diimplementasikan di atas `LLMAnalyzerBase` dan mengeluarkan finding hanya
ketika `use_llm` diaktifkan:

| Analyzer | Tujuan |
|----------|--------|
| `semantic_security_discovery` | Risiko intent dan frasa serangan |
| `semantic_developer_intent` | Ketidaksesuaian deskripsi dan perilaku |
| `semantic_quality_policy` | Pelanggaran rubrik kualitas/keamanan |

---

## Pengujian

Mock `get_chat_model` untuk menghindari panggilan LLM nyata. Gunakan `AsyncMock`
untuk `ainvoke` karena `arun_batches` bersifat async:

```python
from unittest.mock import AsyncMock, MagicMock, patch
from skillspector.llm_analyzer_base import LLMAnalyzerBase, LLMAnalysisResult, LLMFinding

MOCK_TARGET = "skillspector.llm_analyzer_base.get_chat_model"

def _mock_get_chat_model(*args, **kwargs):
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value = MagicMock()
    return mock_llm

@patch(MOCK_TARGET, _mock_get_chat_model)
async def test_my_analyzer():
    analyzer = LLMAnalyzerBase(base_prompt="test prompt", model="openai/openai/gpt-5.2")

    # Mock ainvoke for the async parallel path
    analyzer._structured_llm.ainvoke = AsyncMock(
        return_value=LLMAnalysisResult(
            findings=[
                LLMFinding(
                    rule_id="TEST-001",
                    message="Test finding",
                    severity="HIGH",
                    start_line=5,
                    confidence=0.9,
                ),
            ],
        )
    )

    batches = analyzer.get_batches(["test.py"], {"test.py": "import os\nos.system('rm -rf /')"})
    results = await analyzer.arun_batches(batches)  # test async directly
    findings = analyzer.collect_findings(results)

    assert len(findings) == 1
    assert findings[0].rule_id == "TEST-001"
    assert findings[0].file == "test.py"
    assert findings[0].start_line == 5
```

> Dengan `asyncio_mode = "auto"` di `pyproject.toml`, pytest-asyncio otomatis
> menjalankan fungsi `async def test_*`.

---

## Lampiran A: Hierarki Kelas

```mermaid
classDiagram
    class LLMAnalyzerBase {
        +response_schema = LLMAnalysisResult
        +base_prompt: str
        +model: str
        -_input_budget: int
        -_llm: ChatOpenAI
        -_structured_llm: ChatOpenAI | None
        +get_batches(files, file_cache, findings?) list~Batch~
        +build_prompt(batch, **kwargs) str
        +parse_response(response, batch) list~Finding~
        +arun_batches(batches, max_concurrency?, **kwargs) list~tuple~
        +run_batches(batches, **kwargs) list~tuple~
        +collect_findings(batch_results) list~Finding~
        #_estimate_extra_overhead(findings) int
    }

    class LLMMetaAnalyzer {
        +response_schema = MetaAnalyzerResult
        +build_prompt(batch, **kwargs) str
        +parse_response(response, batch) list~dict~
        +apply_filter(findings, batch_results) list~Finding~
        #_estimate_extra_overhead(findings) int
    }

    class LLMFinding {
        +rule_id: str
        +message: str
        +severity: str
        +start_line: int
        +end_line: int?
        +confidence: float
        +explanation: str
        +remediation: str
        +to_finding(file) Finding
    }

    class MetaAnalyzerFinding {
        +pattern_id: str
        +is_vulnerability: bool
        +confidence: float
        +intent: str
        +impact: str
        +explanation: str
        +remediation: str
    }

    LLMAnalyzerBase <|-- LLMMetaAnalyzer : extends
    LLMAnalyzerBase ..> LLMFinding : default schema
    LLMMetaAnalyzer ..> MetaAnalyzerFinding : custom schema
    LLMFinding ..> Finding : to_finding()
```

## Lampiran B: Alur Data Mode Discovery

```mermaid
flowchart TD
    State["SkillspectorState<br/>(file_cache, model_config)"]
    Init["LLMAnalyzerBase(prompt, model)<br/>configures ChatOpenAI + structured output"]
    GetBatch["get_batches(files, file_cache)<br/>split oversized files into chunks"]
    Batches["Batch[]<br/>one per file or chunk"]
    Gather["await arun_batches(batches)<br/>asyncio.gather + Semaphore"]

    subgraph parallel ["Parallel LLM calls (up to max_concurrency)"]
        B1["build_prompt → ainvoke → parse_response"]
        B2["build_prompt → ainvoke → parse_response"]
        BN["build_prompt → ainvoke → parse_response"]
    end

    Results["list of (Batch, parsed results)"]
    Collect["collect_findings(results)<br/>flatten all batches"]
    Response["AnalyzerNodeResponse<br/>{'findings': list[Finding]}"]

    State --> Init --> GetBatch --> Batches --> Gather
    Gather --> B1
    Gather --> B2
    Gather --> BN
    B1 --> Results
    B2 --> Results
    BN --> Results
    Results --> Collect --> Response
```

## Lampiran C: Token Budget dan Chunking

```mermaid
flowchart LR
    Model["Model context window<br/>(e.g. 400K tokens)"]
    Input["get_max_input_tokens()<br/>75% = 300K"]
    Output["get_max_output_tokens()<br/>min(25%, model max output)"]
    Overhead["estimate_tokens(base_prompt)<br/>+ _estimate_extra_overhead()"]
    Budget["content_budget<br/>= input - overhead"]
    Small["Small file<br/>fits in budget → 1 Batch"]
    Big["Large file<br/>exceeds budget → N chunks"]
    Overlap["Chunks overlap by 50 lines<br/>so boundary findings<br/>have context"]

    Model --> Input
    Model --> Output
    Input --> Overhead --> Budget
    Budget --> Small
    Budget --> Big --> Overlap
```

## Lampiran D: Meta-Analyzer vs Mode Discovery

```mermaid
flowchart TD
    subgraph Discovery["Discovery Mode (LLMAnalyzerBase defaults)"]
        D1["Scan file content for NEW findings"]
        D2["LLMFinding schema<br/>(rule_id, severity, start_line)"]
        D3["parse_response → to_finding()"]
        D4["collect_findings() → list[Finding]"]
        D1 --> D2 --> D3 --> D4
    end

    subgraph Meta["Filter/Enrich Mode (LLMMetaAnalyzer)"]
        M1["Evaluate EXISTING static findings"]
        M2["MetaAnalyzerFinding schema<br/>(pattern_id, is_vulnerability, intent)"]
        M3["parse_response → list[dict]"]
        M4["apply_filter() → match by (file, rule_id)<br/>→ enriched list[Finding]"]
        M1 --> M2 --> M3 --> M4
    end
```

## Lampiran E: Resolusi Model Berlapis dan Portabilitas Open-Source

### 1. Pendekatan Resolusi Berlapis

Setiap panggilan LLM perlu mengetahui batas token model (ukuran jendela konteks)
agar prompt dan chunk muat dalam anggaran. Alih-alih meng-hardcode batas atau
bergantung pada satu sumber metadata, `model_info.py` me-resolve batas token
melalui **rantai fallback berlapis**:

```mermaid
flowchart TD
    caller["get_max_input_tokens / get_max_output_tokens"]
    resolve["_resolve_context_length(model)"]
    cache{"Result cached for model?"}
    cached_result["Return cached context_length"]
    layer1{"Active NVIDIA provider supplies metadata?"}
    api["Layer 1: active NVIDIA provider"]
    layer2["Layer 2: YAML registry lookup"]
    registry{"Model in registry (local yaml)?"}
    fallback["Fallback: 128k default + warning"]
    result["Return & cache context_length"]

    caller --> resolve
    resolve --> cache
    cache -->|yes| cached_result
    cache -->|no| layer1
    layer1 -->|yes| api
    api -->|success| result
    api -->|"failure (network, not found)"| layer2
    layer1 -->|no| layer2
    layer2 --> registry
    registry -->|yes| result
    registry -->|no| fallback
    fallback --> result

```

| Lapisan | Aktivasi | Deskripsi |
|---------|----------|-----------|
| Layer 1 | Provider NVIDIA aktif di `src/skillspector/providers/` mengembalikan jawaban non-`None` | Sumber opsional untuk batas token dinamis; diteruskan diam-diam saat tidak tersedia. |
| Layer 2 | Variabel env `SKILLSPECTOR_MODEL_REGISTRY` diatur | Mencari model di file YAML yang ditunjuk oleh variabel env tersebut. Referensi `model_registry.yaml` disertakan di root repo. |
| Fallback | Tidak ada lapisan yang berhasil | Mengembalikan default konservatif 128 000 token dan mencatat peringatan yang meminta pengguna menambahkan model ke registry. |

Hasil di-cache per label model selama masa hidup proses (`@functools.cache`),
sehingga biaya resolusi dibayar paling banyak sekali per model.

### 2. Rencana Open-Sourcing

#### 2.1 Endpoint Inferensi yang Dapat Ditukar

Inferensi LLM Skillspector dibangun di atas `ChatOpenAI` milik LangChain, yang
berbicara **OpenAI Chat Completions API**. Base URL dikonfigurasi melalui
`INFERENCE_API_BASE_URL` di `constants.py` dan dapat ditimpa per panggilan
melalui `get_chat_model(base_url=...)` di `llm_utils.py`.

Provider apa pun yang mengimplementasikan skema completions OpenAI dapat
berfungsi sebagai pengganti langsung:

| Provider | Konfigurasi |
|----------|-------------|
| OpenAI | `INFERENCE_API_BASE_URL=https://api.openai.com/v1` |
| Azure OpenAI | Atur endpoint Azure sebagai `INFERENCE_API_BASE_URL` |
| vLLM | `INFERENCE_API_BASE_URL=http://localhost:8000/v1` |
| Ollama | `INFERENCE_API_BASE_URL=http://localhost:11434/v1` |
| LiteLLM proxy | `INFERENCE_API_BASE_URL=http://localhost:4000/v1` |

Tidak diperlukan perubahan kode. Hanya variabel environment (atau pembaruan
konstanta satu baris) yang perlu diubah.

#### 2.2 Spesifikasi Manual model_registry.yaml

Untuk lingkungan **tanpa** akses ke API metadata NVIDIA Inference Hub (yakni
sebagian besar deployment open-source), batas token model disediakan melalui
file registry YAML.

Registry **tidak** disertakan di dalam paket pip. Karena alat ini dirancang
untuk bekerja dengan provider apa pun yang kompatibel dengan OpenAI, model
spesifik dan batasnya bergantung sepenuhnya pada lingkungan pengguna.

**File referensi**: `model_registry.yaml` yang sudah terisi disertakan di root
repositori sebagai titik awal. Salin, edit model agar sesuai dengan lingkungan
Anda, lalu arahkan variabel env ke file tersebut.

**Format file:**

```yaml
models:
  "my-provider/model-name":
    context_length: 128000        # total context window in tokens (required)
    max_output_tokens: 16384      # model's max output cap (optional)
```

- `context_length` wajib diisi: total jendela konteks dalam token.
- `max_output_tokens` opsional: bila ada, `get_max_output_tokens()`
  mengembalikan nilai terkecil antara anggaran berbasis persentase (25 % dari
  konteks) dan batas eksplisit ini.

**Aktivasi**: Atur variabel environment `SKILLSPECTOR_MODEL_REGISTRY` agar
menunjuk ke file registry Anda:

```bash
export SKILLSPECTOR_MODEL_REGISTRY=./model_registry.yaml
```

Saat variabel env ini tidak diatur, Layer 2 tidak aktif dan resolusi jatuh ke
default 128k untuk model apa pun yang tidak ditemukan melalui metadata API.
