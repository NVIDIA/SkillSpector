# Pemindaian Data Kumpulan Eval

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../EVAL_DATASETS.md)

SkillSpector memperlakukan kumpulan data eval yang dibuat sebagai data kasus uji, bukan logika skill yang terinstal.

Analisis pola statis melewati berkas kumpulan data ini:

- `evals/evals.json`
- `evals/evals.jsonl`
- `evals/evals.yaml`
- `evals/evals.yml`
- `eval/dataset.json`
- `eval/dataset.jsonl`
- `eval/dataset.yaml`
- `eval/dataset.yml`

Hal ini berlaku untuk format agentskills.io dan format ACES generasi lama. Analisis keamanan masih mencakup kode skill yang dapat dieksekusi, instruksi, skrip, dependensi, metadata MCP, dan permukaan waktu instalasi. Prompt eval, output yang diharapkan, pernyataan, dan string kebenaran dasar tidak diperlakukan sebagai kode yang mengakses kredensial atau mengalihkan data.
