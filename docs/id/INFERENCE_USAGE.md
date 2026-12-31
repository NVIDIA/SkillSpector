# Telemetri penggunaan inferensi

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../INFERENCE_USAGE.md)

SkillSpector mengekspos penggunaan LLM yang dilaporkan provider dalam laporan JSON sehingga konsumen CI dapat menghitung biaya tanpa menyisir log atau memperkirakan token. Kontrak sengaja mentah: SkillSpector menormalisasi penghitung token dan provenansi model, tetapi tidak melampirkan harga atau menghitung nilai mata uang. Ini memungkinkan sistem aliran bawah menerapkan katalog harga berlaku efektif tanpa menjalankan ulang pemindaian keamanan.

## Kontrak JSON

Jalankan pemindaian dengan output dapat dibaca mesin:

```bash
skillspector scan ./my-skill --format json
```

Setiap respons provider yang berhasil diamati menyumbangkan satu entri ke `metadata.inference_usage`:

```json
{
  "metadata": {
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
        "reasoning_tokens": 25,
        "total_tokens": 1100
      }
    ]
  }
}
```

| Bidang | Arti |
|---|---|
| `node` | Analisis SkillSpector yang membuat permintaan. |
| `request_kind` | Bentuk pemanggilan, seperti `structured_output` atau `chat_completion`. |
| `provider` | Pengidentifikasi provider yang disaring; tidak pernah berisi endpoint atau kredensial. |
| `model` | Identitas model yang dikembalikan provider saat tersedia, jika tidak model yang diminta tepat. |
| `model_source` | `provider_response` ketika respons secara tegas mengidentifikasi model yang diselesaikan berbeda; `requested_model` ketika identitas tidak ada atau tidak dapat dibedakan dari cadangan yang dikonfigurasi klien. |
| `usage_source` | Selalu `provider_response`. SkillSpector tidak menghasilkan catatan penggunaan yang diperkirakan. |
| `prompt_tokens` | Total token input yang dinormalisasi, termasuk baca cache dan tulis cache. |
| `completion_tokens` | Token output yang dilaporkan provider. |
| `cached_tokens` | Token input baca cache; subset dari `prompt_tokens`. |
| `cache_write_tokens` | Token input pembuatan cache; subset dari `prompt_tokens`. |
| `reasoning_tokens` | Partisi token penalaran yang dilaporkan provider, biasanya subset penggunaan penyelesaian. |
| `total_tokens` | Total provider, dinormalisasi ke `prompt_tokens + completion_tokens` ketika kedua partisi diketahui. |

Bidang penghitung bersifat opsional karena provider dan transportasi mengekspos berbagai tingkat detail. Nol yang hadir adalah nol yang diamati. Bidang yang hilang berarti provider tidak mengekspos penghitung itu; tidak boleh diperlakukan sebagai nol.

## Provenansi model

`model_source` dan `usage_source` menjawab pertanyaan yang berbeda:

- `usage_source=provider_response` berarti semua penghitung token dalam catatan berasal dari respons provider yang selesai. SkillSpector tidak pernah menghasilkan penghitung penagihan dari panjang prompt, tokenizer lokal, atau anggaran token analisis.
- `model_source=provider_response` berarti provider mengembalikan identitas model yang valid dapat dibedakan dari nilai yang diminta. Ini adalah identitas terkuat untuk harga karena gateway dapat merute alias ke model yang berbeda yang diterapkan.
- `model_source=requested_model` berarti respons memiliki penghitung penggunaan tetapi tidak ada identitas model yang dapat diverifikasi secara independen. Ini mencakup klien LangChain yang menyalin model yang dikonfigurasi ke dalam metadata respons ketika provider mengabaikan bidang tersebut. `model` kemudian adalah model tepat yang diminta SkillSpector; harga di aliran bawah dapat menggunakannya, tetapi harus mempertahankan provenansi yang lebih lemah.

Model yang dikonfigurasi diselesaikan secara independen untuk setiap slot analisis. Prioritas umum adalah:

1. `SKILLSPECTOR_MODEL_<SLOT>`
2. `SKILLSPECTOR_MODEL`
3. default provider yang aktif untuk slot itu
4. default umum provider yang aktif

Misalnya, `SKILLSPECTOR_MODEL_META_ANALYZER` hanya memengaruhi slot `meta_analyzer`, sementara `SKILLSPECTOR_MODEL` mengganti setiap slot yang tidak memiliki pengesalan khusus slot. Slot yang dikonfigurasi bukan bukti bahwa permintaan berjalan. Hanya catatan `inference_usage` yang sesuai membuktikan bahwa SkillSpector menerima respons provider dengan penghitung penggunaan.

## Semantik cache dan total token

SkillSpector menormalisasi perbedaan provider ke dalam satu bentuk penambahan harga:

```text
uncached prompt = prompt_tokens - cached_tokens - cache_write_tokens
total tokens    = prompt_tokens + completion_tokens
```

Respons kompatibel OpenAI secara umum melaporkan token baca-cache sebagai partisi yang sudah termasuk dalam token prompt. Respons mentah Anthropic melaporkan input biasa, baca cache, dan pembuatan cache secara terpisah. SkillSpector menambahkan partisi cache mentah Anthropic tepat sekali sehingga `prompt_tokens` inklusif untuk kedua bentuk respons.

Detail TTL pembuatan cache Anthropic, saat ada, digabungkan ke dalam `cache_write_tokens`. SkillSpector saat ini tidak mengirim kontrol prompt-cache, sehingga tidak memilih antara tingkat tulis cache 5 menit dan 1 jam yang terpisah. Harga di aliran bawah tidak boleh menyimpulkan TTL yang tidak dipertahankan respons provider.

`reasoning_tokens` adalah partisi diagnostik dan tidak boleh ditambahkan ke `completion_tokens` kali kedua. Demikian pula, baca cache dan tulis cache tidak boleh ditambahkan ke `prompt_tokens` setelah normalisasi.

## Penggunaan yang hilang dan integrasi fail-closed

`metadata.inference_usage` selalu berupa daftar dalam output JSON. Daftar kosong berarti penggunaan tidak dapat diamati. Ini **tidak** berarti tidak ada LLM yang berjalan, permintaan gratis, atau jumlah token nol. Penyebab umum termasuk provider atau transportasi CLI yang tidak mengekspos penghitung, panggilan LLM yang gagal sebelum respons, atau pemindaian statis saja.

Observabilitas biaya dan validitas gerbang keamanan adalah keputusan terpisah. Konsumen JSON harus:

1. mengharuskan objek JSON tingkat atas yang dapat diurai;
2. menganggap keluar proses fatal atau `execution_successful: false` sebagai kesalahan validasi yang memblokir;
3. mengangkat `analysis_completeness.ledger_exceptions` untuk diagnosis;
4. menerapkan kebijakan keamanan ke `risk_assessment.recommendation`; dan
5. menyerap setiap catatan `inference_usage` yang valid, termasuk catatan yang dipertahankan dalam percobaan LLM yang gagal, karena pemindaian yang gagal masih dapat menimbulkan biaya provider.

Telemetri yang rusak harus diabaikan tanpa mengubah pemindaian yang sebaliknya valid menjadi kegagalan. Sebaliknya, telemetri penggunaan yang valid tidak boleh membuat pemindaian keamanan yang tidak lengkap lolos. Alat integrasi yang mencoba ulang pemindaian LLM yang gagal dalam mode statis saja harus menyerap penggunaan percobaan yang gagal sekali dan menghindari perhitungan ganda payload coba ulang.

## Privasi dan batas kepercayaan

Laporan menggunakan allowlist yang eksplisit. Catatan penggunaan hanya berisi label terbatas dan penghitung provider non-negatif. Mereka tidak berisi prompt, penyelesaian, konten skill yang dianalisis, kredensial, header, URL endpoint, ID permintaan provider, atau metadata mentah provider. Catatan dengan sumber yang tidak diketahui, label tidak valid, penghitung negatif atau tidak terbatas, atau tanpa penghitung dihilangkan.

Laporan JSON diperlakukan sebagai input yang tidak dipercaya di setiap batas aliran bawah. Validasi kembali bidang yang diizinkan allowlist dan rentang penghitung sebelum menambahkan metrik atau menerapkan harga.

## Serapan downstream

Serapan yang dimaksud adalah:

```text
SkillSpector provider response
  -> metadata.inference_usage in the SkillSpector JSON report
  -> integrating evaluator validates and projects raw usage
  -> CI publishes a versioned metrics artifact
  -> dashboard applies an effective-dated pricing catalog
```

Evaluator harus mempertahankan `provider`, `model`, `model_source`, `usage_source`, identitas analisis/permintaan, dan setiap partisi token yang diamati. Perhitungan mata uang berada di aliran bawah sehingga penggunaan historis dapat dihitung ulang harga saat katalog dikoreksi tanpa menulis ulang artefak pemindaian asli.
