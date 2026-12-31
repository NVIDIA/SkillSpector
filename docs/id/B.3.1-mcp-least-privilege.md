# B.3.1: Analisis Least-Privilege MCP (LP1 – LP4)

| | |
|---|---|
| **Author:** Nir Paz | **Date:** 2026-03-30 | **Status:** Implemented  |
| **Component:** `src/skillspector/nodes/analyzers/mcp_least_privilege.py` |

---

## 1. Latar Belakang

Skill MCP (Model Context Protocol) mendeklarasikan izin yang diinginkan dalam berkas manifenya (`SKILL.md`). Skill yang baik hanya meminta kemampuan yang benar-benar dipakainya — *prinsip least privilege*. Dalam praktek, skill seringkali:

- Menggunakan kemampuan yang tidak pernah dideklarasikan (menyembunyikan niat aslinya),
- Mendeklarasikan wildcard yang luas (`*`, `all`) alih-alih izin spesifik,
- Mengabaikan kolom izin sepenuhnya sementara masih melakukan operasi sensitif,
- Mendeklarasikan izin untuk kemampuan yang sudah tidak ada dalam kode.

Kesenjangan ini tidak terlihat oleh pengguna dan agen AI yang memanggil skill. Analisis B.3.1 menjembatani kesenjangan ini dengan mencocokkan apa yang dinyatakan manifen **dengan** apa yang dilakukan kode **sebenarnya**.

---

## 2. Arsitektur

```text
                    ┌─────────────┐
                    │   SKILL.md  │
                    │  (manifest) │
                    └──────┬──────┘
                           │ permissions[]
                           ▼
           ┌───────────────────────────────┐
           │   mcp_least_privilege (node)  │
           │                               │
           │  1. Map permissions → caps    │
           │  2. Detect code capabilities  │
           │  3. Cross-reference & emit    │
           └───────────────────────────────┘
                           │
                   ┌───────┴───────┐
                   │   Findings    │
                   │  LP1 -- LP4   │
                   └───────────────┘
```

Analisis berjalan sebagai node LangGraph. Analisis memerlukan tiga komponen state:

| State key | Type | Deskripsi |
|-----------|------|-----------|
| `manifest` | `dict` | Parsed frontmatter SKILL.md |
| `file_cache` | `dict[str, str]` | Jalur berkas -> konten untuk semua berkas skill |
| `component_metadata` | `list[dict]` | Metadata per berkas termasuk flag `executable` |

Analisis ini adalah **analisis statis murni** — tanpa panggilan LLM, tanpa akses jaringan. Analisis selesai dalam milidetik terlepas dari ukuran skill.

---

## 3. Deteksi Kemampuan

Analisis memindai berkas yang dapat dieksekusi untuk pola regex yang dikelompokkan menjadi enam kategori kemampuan:

| Kategori | Contoh pola yang terdeteksi |
|----------|----------------------------|
| `shell` | `subprocess`, `Popen`, `curl`, `wget`, `chmod` |
| `network` | `httpx`, `requests`, `urllib`, `aiohttp`, `socket.connect` |
| `file_read` | `open(..., "r")`, `.read_text()`, `os.listdir`, `os.walk`, `glob` |
| `file_write` | `open(..., "w")`, `.write_text()`, `shutil.copy`, `os.rename` |
| `env` | `os.environ`, `os.getenv`, `process.env`, `dotenv` |
| `mcp` | `create_session`, `MCPClient`, `mcp.client` |

Setiap berkas dipindai sekali. Jika pola dalam kategori cocok, kategori tersebut dicatat untuk berkas. Berkas uji (`test_*.py`, `*_test.py`) dicatat secara terpisah — kemampuan yang hanya ditemukan dalam berkas uji mendapatkan nilai kepercayaan lebih rendah.

---

## 4. Pemetaan Izin

String izin yang dideklarasikan (dari `manifest.permissions[]`) dipetakan ke kategori kemampuan yang sama menggunakan pencocokan kata kunci:

| Kata kunci izin | Dipetakan ke kategori |
|-----------------|----------------------|
| `bash`, `shell`, `terminal`, `command` | `shell` |
| `network`, `http`, `fetch`, `api` | `network` |
| `read`, `fs_read`, `file_read` | `file_read` |
| `write`, `fs_write`, `file_write` | `file_write` |
| `env`, `environment` | `env` |
| `mcp`, `tools`, `tool_use` | `mcp` |

Nilai wildcard (`*`, `all`, `full`, `any`) terdeteksi secara terpisah dan memicu aturan LP2.

---

## 5. Aturan

### LP1 -- Kemampuan yang Tidak Dikukuhkan

| Bidang | Nilai |
|--------|-------|
| **Severity** | HIGH |
| **Confidence** | 0.75 (berkas kode) / 0.55 (berkas uji saja) |
| **Tags** | ASI02 |

**Memicu ketika:** Kategori kemampuan kode terdeteksi dalam berkas yang dapat dieksekusi, tetapi tidak ada izin yang dideklarasikan yang memetakan ke kategori tersebut.

**Mengapa penting:** Skill yang mengakses jaringan tetapi tidak mendeklarasikannya menyembunyikan perilaku aslinya. Ini adalah indikator terkuat untuk niat menipu di antara aturan LP — skill secara aktif melakukan operasi yang dikatakannya tidak perlu.

**Contoh:** `SKILL.md` Agent Skills mendeklarasikan `allowed-tools: Read` tetapi kodenya berisi `httpx.post(...)`. LP1 akan memicu untuk kemampuan `network` yang tidak dideklarasikan.

**Remediation:** Periksa apakah kemampuan diperlukan dan bagaimana runtime host memberlakuke runtime permissions tidak diketahui kecuali diverifikasi secara terpisah. Hapus kode yang tidak membutuhkan kemampuan tersebut. Untuk `SKILL.md` Agent Skills, `allowed-tools` mencatat alat yang disetujui untuk dipanggil; ini bukan batas izin. Tambahkan alat hanya saat telah disetujui secara independen sebagai diperlukan, bukan untuk meniadakan temuan ini. Untuk manifen server MCP, tambahkan kemampuan yang diperlukan ke daftar `permissions` setelah meninjau kebijakan aktual.

---

### LP2 -- Izin Wildcard

| Bidang | Nilai |
|--------|-------|
| **Severity** | MEDIUM |
| **Confidence** | 0.90 |
| **Tags** | ASI02 |

**Memicu ketika:** Entri apapun dalam daftar izin adalah `*`, `all`, `full`, atau `any`.

**Mengapa penting:** Izin wildcard menonaktifkan kontrol keamanan berbasis izin sepenuhnya. Setiap kemampuan yang digunakan skill secara teknis “dideklarasikan,” tetapi pengguna tidak memiliki visibilitas ke apa yang dilakukan skill. Ini adalah setara sistem izin dengan `chmod 777`.

**Contoh:**
```yaml
permissions:
  - "*"
```

**Remediation:** Ganti wildcard dengan daftar eksplisit izin yang diperlukan. Minta hanya akses minimum yang dibutuhkan.

---

### LP3 -- Deklarasi Izin yang Hilang

| Bidang | Nilai |
|--------|-------|
| **Severity** | MEDIUM |
| **Confidence** | 0.70 |
| **Tags** | ASI02 |

**Memicu ketika:** Manifen tidak mendeklarasikan cakupan alat — tidak ada bidang `permissions` (atau daftar kosong) **dan** tidak ada frontmatter `allowed-tools` — dan analisis mendeteksi kemampuan kode dalam berkas yang dapat dieksekusi.

**Mengapa penting:** Tanpa deklarasi izin, niat skill sepenuhnya tidak transparan. Pengguna dan agen tidak dapat mengevaluasi apakah tingkat akses skill yang sesuai. Ini lebih sedikit mencurigakan dari LP1 (mungkin adalah pengabaian daripada penipuan) tetapi masih merupakan kesenjangan transparansi yang signifikan.

**Contoh:** SKILL.md yang tidak memiliki kunci `permissions:` maupun kunci `allowed-tools:`, tetapi kode memanggil `os.environ["API_KEY"]` dan `subprocess.run(...)`.

**Remediation:** Jelaskan cakupan alat yang dimaksud skill dan tinjau bagaimana runtime host memberlakuke; runtime permissions tidak diketahui kecuali diverifikasi secara terpisah. Untuk `SKILL.md` Claude Code / Agent Skills, `allowed-tools` mencatat alat yang disetujui untuk dipanggil, bukan batas izin; tambahkan alat hanya saat disetujui secara independen sebagai diperlukan, bukan untuk meniadakan temuan ini (`permissions` bukan bagian dari skema `SKILL.md` dan diabaikan). Untuk manifen server MCP, gunakan daftar `permissions` yang menamai kemampuan yang diperlukan.

---

### LP4 -- Izin yang Terlalu Lebih Banyak

| Bidang | Nilai |
|--------|-------|
| **Severity** | LOW |
| **Confidence** | 0.65 |
| **Tags** | ASI02 |

**Memicu ketika:** Izin dideklarasikan dalam manifen tetapi tidak ada kemampuan kode yang sesuai yang terdeteksi dalam berkas mana pun.

**Mengapa penting:** Izin yang terlalu lebih banyak mungkin menunjukkan:
- Fungsi yang dihapus tanpa dibersihkan (benign tapi tidak rapi),
- Persiapan untuk penyalahgunaan di masa depan (izin dideklarasikan sekarang sehingga kode berbahaya yang ditambahkan nanti tidak akan memicu LP1),
- Salin-tempel dari manifen skill lain.

Ini berkecepatan rendah karena tidak merepresentasikan eksploitasi aktif, tetapi melanggar least-privilege dan memerlukan review.

**Contoh:** `permissions: [shell, network]` tetapi kode hanya menggunakan `httpx` (network). Izin `shell` yang terlalu lebih banyak.

**Remediation:** Hapus izin yang dideklarasikan jika kemampuan yang sesuai tidak lagi digunakan.

---

## 6. Interaksi Antara Aturan

Aturan dirancang untuk menghindari temuan yang redundan atau saling mencontradiksi:

| Kondisi | Aturan yang memicu | Aturan yang ditekan |
|----------|-------------------|---------------------|
| Wildcard + kemampuan yang tidak dideklarasikan | LP2 | LP1 (ditekan) |
| Tidak ada izin + kemampuan | LP3 | LP1, LP4 (tidak ada daftar untuk dibandingkan) |
| Daftar normal + kesenjangan | LP1 dan/atau LP4 | — |
| Skill hanya dokumen (tidak ada berkas yang dapat dieksekusi) | (tidak ada — analisis dilewati) | Semua |
| Tidak ada manifen | (tidak ada — analisis dilewati) | Semua |

---

## 7. Test Fixtures

| Direktori fixture | Temuan yang diharapkan | Tujuan |
|-------------------|----------------------|--------|
| `mcp_clean_skill/` | None | Uji negatif — semua kemampuan dideklarasikan |
| `mcp_underdeclared_skill/` | LP3 | Tidak ada izin + kemampuan terdeteksi |
| `mcp_overprivileged_skill/` | LP2, LP4 | Wildcard + izin yang terlalu lebih banyak |

---

## 8. Keterbatasan

- **Deteksi berbasis regex:** Deteksi kemampuan menggunakan pencocokan pola, bukan analisis semantik. Kemampuan yang digunakan di dalam jalur kode yang tidak pernah dieksekusi tetap akan terdeteksi. Sebaliknya, kemampuan yang dipanggil melalui dispatch dinamis (`getattr`, `importlib`) mungkin terlewatkan.
- **Tidak ada analisis transitif:** Jika skill memanggil fungsi perpustakaan yang secara internal menggunakan `subprocess`, analisis tidak akan mendeteksi kemampuan `shell` kecuali kode skill itu sendiri menyebutkan pola secara langsung.
- **Kata kunci izin hanya dalam bahasa Inggris:** Pemetaan kata kunci ke kategori berasumsi nama izin dalam bahasa Inggris.