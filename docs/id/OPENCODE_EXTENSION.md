# Perpanjangan (Extension) OpenCode SkillSpector

SkillSpector dapat dipasang ke OpenCode sebagai perpanjangan lokal. Perpanjangan ini
mendaftarkan alat `skillspector_scan` dan perintah garis miring `/skillspector` yang
menjalankan CLI SkillSpector yang sudah ada.

## Persyaratan

- OpenCode 1.x. Perpanjangan ini memakai API alat kustom V1. OpenCode 2.x
  membutuhkan [port plugin](https://opencode.ai/docs/build/plugins/migrate-v1/#migrate-custom-tools).
- Python dalam [rentang yang didukung paket](../pyproject.toml); Python 3.12 atau 3.13
  direkomendasikan untuk roda YARA yang sudah dibangun ulang (prebuilt). Lihat
  [catatan instalasi](../README.md#python-installation-notes).
- `uv` direkomendasikan.
- Repositori ini di-clone secara lokal.
- Node 22+ untuk menguji unit perpanjangan (stripping tipe, tanpa dependensi tambahan).

## Instalasi

Untuk satu proyek, salin direktori `.opencode/` dari repositori ini ke akar proyek:

```bash
cp -r /path/to/SkillSpector/.opencode /path/to/my-project/
```

Untuk semua proyek, salin `tools/` dan `commands/` langsung ke direktori konfigurasi
OpenCode Anda:

```bash
opencode_config="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
mkdir -p "$opencode_config"
cp -R /path/to/SkillSpector/.opencode/tools /path/to/SkillSpector/.opencode/commands "$opencode_config/"
```

Ini menempatkan perintah garis miring di
`$opencode_config/commands/skillspector.md` dan alat beserta bantuannya di
`$opencode_config/tools/`.

Pastikan `skillspector` ada di PATH, atau arahkan `SKILLSPECTOR_BIN` ke biner tersebut:

```bash
export SKILLSPECTOR_BIN=/path/to/SkillSpector/.venv/bin/skillspector
```

Restart OpenCode atau mulai sesi baru untuk menemukan `/skillspector`.
Untuk memverifikasi instalasi global di OpenCode 1.x, jalankan `opencode debug config`
dari direktori yang tidak memiliki `.opencode/` di dalamnya maupun di direktori induknya.
Pastikan `skillspector` muncul di bawah `command`. Salinan lokal per proyek
sebaliknya dapat menyembunyikan instalasi global yang salah tempat.

## Pindai Dasar

Di OpenCode:

```text
/skillspector ./my-skill
```

Setara dengan CLI (hanya analisis statis):

```bash
skillspector scan ./my-skill --no-llm --format json
```

Sebelum memulai CLI, alat menanyakan ke OpenCode kemampuan yang digunakan oleh
pemanggilan itu: bacaan target (dan pemuatan jarak jauh), penulisan laporan, jalur
eksternal, serta subproses CLI. Permintaan yang ditolak menghentikan pemanggilan
sebelum subproses dimulai.

### Izin dan Pemeriksaan Jalur

- OpenCode menyimpan jawaban "always" sebagai aturan karakter pengganti (wildcard),
  tempat `*` dan `?` mencocokkan teks apa pun dan `\` cocok dengan `/`. Ketika
  target, jalur laporan, URL atau jalur biner mengandung salah satu karakter ini
  secara harfiah (`\` hanya di luar Windows), alat tidak menyimpan aturan apa pun,
  sehingga persetujuan hanya berlaku untuk panggilan tersebut.
- Sebelum memulai CLI, alat menolak target lokal, jalur laporan, atau jalur biner
  absolut yang melewati symlink. CLI mengulang pemeriksaan target dan laporan saat
  membuka berkas, tanpa mengikuti symlink, sehingga symlink yang ditukar setelah
  pemeriksaan alat membuat pindai gagal alih-alih membaca atau menulis di tempat lain.
- Biner CLI dipercaya berdasarkan lokasinya: `SKILLSPECTOR_BIN`, `.venv` worktree,
  atau `PATH`. Siapa pun yang dapat menulis ke lokasi tersebut dapat mengubah apa yang
  dijalankan, dengan atau tanpa symlink, sehingga simpan biner di tempat hanya Anda
  yang dapat menulis.

## Parameter Alat

- `target`: jalur, URL, zip, repositori Git, atau `SKILL.md` untuk dipindai.
- `format`: `terminal`, `json`, `markdown`, atau `sarif`. Default: `json`.
- `output`: jalur laporan opsional.
- `noLlm`: default `true`.

Pindai statis punya batas subproses 120 detik. Dengan `noLlm=false`, batasnya
630 detik, independent dari anggaran alur (workflow) default CLI 1080 detik.
Alat ini dapat menghentikan pindai sebelum tenggat alurnya. Pembatalan sesi tetap
menghentikan pindai; anggaran alur CLI yang lebih lama tidak memperpanjang batas
alat ini. Gunakan CLI langsung untuk pindai yang lebih lama.

Berbeda dari [perpanjangan Pi](PI_EXTENSION.md), alat ini tidak memiliki parameter
`provider`, `model`, `yaraRulesDir`, atau `verbose`: analisis berbasis LLM dikonfigurasi
melalui lingkungan (lihat di bawah).

## Analisis Berbasis LLM

Pindai statis adalah default. Untuk memakai analisis semantik LLM, konfigurasikan
provider yang didukung sebelum membuka OpenCode, lalu panggil alat dengan `noLlm`
false. Alat mengirim permintaan izin terpisah yang menyebutkan provider, model, dan
tujuan tanpa kredensial sebelum konten skill yang layak dianalisis dapat meninggalkan
host:

```text
Use skillspector_scan on ./my-skill with noLlm=false.
```

```bash
export SKILLSPECTOR_PROVIDER=nv_build
export NVIDIA_INFERENCE_KEY=nvapi-...
# Opsional; biarkan kosong untuk memakai model default bundled nv_build.
# export SKILLSPECTOR_MODEL=z-ai/glm-5.3-flash
```

Provider lain yang valid dan variabel kredensialnya daftar dalam tabel
[Analisis LLM](../README.id.md#llm-analysis) utama. Perpanjangan meneruskan lingkungan
ke CLI SkillSpector yang sudah ada, tetapi tidak pernah memasukkan kredensial ke dalam
permintaan izin. Keluaran yang terlihat model dibatasi dan melakukan redaksi pada nilai
dan nama kredensial provider yang didukung.

## Uji Unit

Bantuan alat murni ada di `.opencode/tools/skillspector_scan_lib.ts` tanpa dependensi,
yang dicakup oleh `tests/opencode/skillspector_scan_lib.test.ts` melalui `node --test`
standar (nol dependensi baru):

```bash
node --test tests/opencode/skillspector_scan_lib.test.ts
```

## Penghapusan

Hapus `tools/skillspector_scan.ts`, `tools/skillspector_scan_lib.ts`, dan
`commands/skillspector.md` dari direktori `.opencode/` proyek Anda atau dari
direktori `$opencode_config` global yang dipakai di atas.