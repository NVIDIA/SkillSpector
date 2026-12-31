# Perpanjangan (Extension) Pi SkillSpector

SkillSpector dapat dipasang ke Pi sebagai paket lokal. Perpanjangan ini mendaftarkan
alat `skillspector_scan` yang menjalankan CLI SkillSpector yang sudah ada.

## Persyaratan

- Pi terpasang.
- Python dalam [rentang yang didukung paket](../pyproject.toml); Python 3.12 atau 3.13
  direkomendasikan untuk roda YARA yang sudah dibangun ulang (prebuilt). Lihat
  [catatan instalasi](../README.id.md#python-installation-notes).
- `uv` direkomendasikan.
- Repositori ini di-clone secara lokal.

## Instalasi

```bash
cd /path/to/SkillSpector
uv sync --python 3.13
pi install /path/to/SkillSpector
```

Di Windows, pindai lokal headless memakai virtualenv perpanjangan atau CLI SkillSpector
yang cocok terpasang di jalur absolut dalam `SKILLSPECTOR_BIN`. Perbarui CLI mandiri
yang lebih lama agar verifikasi jalur lokal dapat diaktifkan.

Lalu muat ulang Pi:

```text
/reload
```

## Pindai Dasar

Minta kepada Pi:

```text
Use skillspector_scan on tests/fixtures/safe_skill/SKILL.md with noLlm=true.
```

Setara dengan CLI:

```bash
.venv/bin/skillspector scan tests/fixtures/safe_skill/SKILL.md --no-llm
```

## Parameter Alat

- `target`: jalur, URL, zip, repositori Git, atau `SKILL.md` untuk dipindai.
- `format`: `terminal`, `json`, `markdown`, atau `sarif`. Default: `terminal`.
- `output`: jalur laporan opsional di dalam workspace sesi. Jalankan `uv sync` di
  checkout perpanjangan setelah memperbaruinya agar CLI bundel dapat menerbitkan laporan
  dengan aman. Jika Anda mengatur `SKILLSPECTOR_BIN`, perbarui CLI tersebut bersama
  perpanjangan. Di platform tanpa keluaran berkas aman, lewati parameter ini.
- `noLlm`: default `true`.
- `provider`: `openai`, `anthropic`, `anthropic_proxy`, `nv_build`, `nv_inference`,
  atau `gemini` (opsional).
- `model`: pengganti model (opsional).
- `yaraRulesDir`: direktori aturan YARA tambahan (opsional).
- `verbose`: progres detail (opsional).

Input di dalam direktori kerja sesi dijalankan tanpa permintaan. Target jarak jauh
dan jalur eksternal memerlukan konfirmasi; alias yang dialihkan juga menampilkan
tujuan resolusinnya. Sesi cetak dan JSON menolak permintaan ini karena tidak dapat
menampilkan dialog. Gunakan mode TUI atau RPC, pindahkan skill ke direktori kerja,
atau jalankan CLI langsung. Target lokal tetap menolak jalur symlink menurut CLI.
Direktori aturan yang hilang gagal sebelum pindai, dan direktif `include` YARA
dimatikan: letakkan berkas aturan mandiri di dalam direktori yang dipilih.

## Analisis Berbasis LLM

Pindai statis adalah default. Untuk memakai analisis semantik LLM, konfigurasikan
kredensial provider di shell Anda sebelum membuka Pi, lalu panggil alat dengan
`noLlm=false` dan sebuah provider.

Pindai statis punya batas proses 120 detik. Pindai LLM eksplisit punya batas
630 detik, independent dari anggaran alur (workflow) default CLI 1080 detik.
Alat ini dapat menghentikan pindai sebelum tenggat alurnya. Mengubah
`SKILLSPECTOR_MAX_WORKFLOW_SECONDS` tidak memperpanjang batas alat ini; gunakan CLI
langsung untuk pindai yang lebih lama.

Contoh:

```text
Use skillspector_scan on ./my-skill with noLlm=false and provider=anthropic.
```

Pi menyembunyikan kredensial provider yang dikonfigurasi (termasuk MiniMax), nilai
kredensial AWS dan LangChain, string berbentuk token, serta penugasan kunci atau token
berlabel di stdout, stderr, dan galat subproses CLI sebelum pemotongan. Berkas laporan
yang ditulis melalui `output` berisi laporan CLI asli.

## Penghapusan

```bash
pi remove /path/to/SkillSpector
```