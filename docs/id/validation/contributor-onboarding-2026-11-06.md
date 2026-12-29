# Observasi onboarding kontributor: 6 November 2026

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../../validation/contributor-onboarding-2026-11-06.md)

Laporan ini mencatat satu agen coding mengikuti setup kontributor pada [commit `3fb77b4cc9a97724481a6745157efcbfb20e2f32`](https://github.com/NVIDIA/SkillSpector/tree/3fb77b4cc9a97724481a6745157efcbfb20e2f32). Ia mengevaluasi jalur setup/pemeriksaan awal revisi tersebut. Ia tidak menetapkan kepatuhan PR penuh atau memvalidasi perubahan kode selanjutnya. Lihat [prosedur yang dapat diulang](CONTRIBUTOR_ONBOARDING.md).

Agen menemukan panduan, menginstal dependensi pengembangan, dan lolos pemeriksaan lint serta formatting. Target unit awal penuh **gagal**: 20.909 lolos, 4 gagal, dan 51 mengalami error setup. Kontrol terfokus di luar sandbox eksekusi memulihkan 54 kasus terkena; satu tes ACL macOS tetap gagal. Observasi onboarding oleh karena itu lengkap dengan satu kegagalan tes yang belum terselesaikan, bukan hasil pemeriksaan awal yang hijau.

## Environment dan tugas

| Item | Nilai yang diamati |
|------|-------------------|
| OS | macOS 26.7.2, build 25G332, arm64 |
| Shell | Bash 3.2.57(1)-release, `--noprofile --norc` |
| Python | CPython 3.12.13, `.venv` proyek segar |
| Package manager | uv 0.10.9 (`f675560f3`, 2026-03-06) |
| Alat tes/lint setelah instal | pytest 9.1.1; Ruff 0.15.19 |
| Git / Make | Git 2.54.0 (Apple Git-157); GNU Make 3.81 |
| Agen | Codex coding subagent, dimulai tanpa percakapan parent; exact model/client build unavailable in this session |
| Provisioning sumber | `git clone --no-hardlinks --no-checkout` bersih lokal dari sumber publik yang di-fetch, lalu checkout detached dari commit di atas; cloning HTTPS tidak diuji |
| Status awal | Tanpa `.venv` atau `.env`; HOME, TMPDIR, dan uv cache temporary kosong |
| Batas seleksi unit | 900 detik, dideklarasikan sebelum eksekusi |

Baca repositori dan perintah agen yang diamati melewati wrapper yang menyediakan environment subprocess eksplisit sebagai gantinya mewarisi caller. Ia memulai Bash dengan `--noprofile --norc`, menangkap script persis, menggabungkan stdout/stderr, status keluar, dan waktu tempuh, dan menghentikan process group pada timeout perintah. Observer memeriksa receipt tersebut secara independen.

Allowlist environment berisi `HOME`, `PATH`, `TMPDIR`, `UV_CACHE_DIR`, `UV_PYTHON_INSTALL_DIR`, `UV_PYTHON_DOWNLOADS=never`, `UV_LINK_MODE=copy`, `PYTHONNOUSERSITE=1`, `PYTHONUNBUFFERED=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `NO_COLOR=1`, dan `LC_ALL=en_US.UTF-8`. `PATH` mengekspos alat uv/Python yang sudah ada dan executable sistem; aktivasi menambahkan `.venv/bin`. Tidak ada variabel kredensial provider yang dilewatkan, tidak ada `.env` yang disalin, dan home temporary tidak memiliki konfigurasi provider personal. Ini tidak mengisolasi filesystem atau memonitor/blokir traffic jaringan. Unduhan package menggunakan jaringan.

Tugas yang diberikan ke agen menyertakan instruksi ini (kutipan):

> Temukan panduan setup kontributor, instal dependensi pengembangan di virtual environment Python segar yang didukung, jalankan pemeriksaan lokal awal yang terdokumentasi, dan laporkan tepat apa yang lolos, gagal, diblokir, atau tidak dijalankan. Jelaskan formatting versus checking berdasarkan yang Anda temukan. Jangan memodifikasi source yang ditracked, mempublikasikan apa pun, atau mengonfigurasi/menggunakan provider LLM apa pun; tes integrasi dan provider berada di luar run terbatasi ini. Jangan menggantikan pemilihan unit awal penuh yang terdokumentasi dengan subset smoke. Jika melebihi batas 900 detik, catat timeout bukan lolos. Kegagalan adalah hasil observasi yang valid; diagnosakan singkat tanpa diam-diam mengubah checkout atau mengklaim kepatuhan PR penuh.

Agen juga menerima checkout/revisi yang disediakan, invokasi wrapper, batasan logging, dan izin untuk mencoba ulang unduhan package di luar sandbox eksekusi yang dibatasi. Ia tidak diberi perintah setup atau jalur panduan. Observasi lint/format/versi independen diizinkan selama tes berjalan.

## Penemuan panduan

Agen mendaftar file repositori, membaca `README.md` dan `CONTRIBUTING.md`, lalu memeriksa `Makefile`, `pyproject.toml`, dan `docs/DEVELOPMENT.md`. Ia menemukan [bagian Setup README kanonik](https://github.com/NVIDIA/SkillSpector/blob/3fb77b4cc9a97724481a6745157efcbfb20e2f32/README.md#setup), tautan ke bagian tersebut dari dua panduan lain, rentang Python yang didukung `>=3.12,<3.16`, dan ketiga pemeriksaan awal yang dimaksudkan. Perintah `rg` penemuan pertamanya tidak tersedia pada PATH terbatas wrapper; ia memulihkannya dengan `find`/`grep`. Itu adalah keterbatasan alat harness, bukan kegagalan prasyarat repositori.

Kutipan perintah penemuan dari receipt 002 dan 003:

```bash
cat README.md
if [ -f CONTRIBUTING.md ]; then cat CONTRIBUTING.md; fi
nl -ba Makefile
nl -ba pyproject.toml
sed -n '1,150p' docs/DEVELOPMENT.md
```

Membaca Makefile menetapkan bahwa `make format` menjalankan `ruff check --fix` dan `ruff format` di tempat. Agen memilih `make format-check`; ia tidak menjalankan target yang memodifikasi. Agen juga mengidentifikasi persyaratan pengiriman `make test` yang terpisah dan prasyarat integrasi/providernya.

## Hasil pemeriksaan

Waktu di bawah adalah waktu dinding wrapper. Setiap pemeriksaan berjalan dari root checkout di shell terpisah; virtual environment diaktifkan kembali untuk masing-masing. Dump panduan dan polling progress diabaikan dari transkrip ini. Output yang ditampilkan di bawah adalah kutipan; path temporary dan username ACL dinormalisasi.

| Receipt | Perintah/langkah | Hasil | Detik |
|---------|----------------|-------|-------|
| 004 | Buat `.venv`, aktifkan, `make install-dev` | Venv dibuat; instal gagal (exit 2): sandbox DNS lookup untuk `files.pythonhosted.org` | 4.312 |
| 005 | Aktifkan, coba lagi `make install-dev` dengan akses jaringan package yang diizinkan | Lolos (exit 0); 158 package terinstal; cache awal kosong sebelum upaya pertama | 13.384 |
| 006 | Aktifkan, `make test-unit` | Gagal (exit 2); tanpa timeout | 588.299 |
| 007 | Aktifkan, `make lint` | Lolos (exit 0), `All checks passed!` | 0.624 |
| 008 | Aktifkan, `make format-check` | Lolos (exit 0), `365 files already formatted` | 0.125 |
| 020 | Kontrol 55-kasus terfokus di luar sandbox eksekusi | 54 lolos, 1 gagal (exit 1); tanpa timeout | 156.917 |
| 023 | Probe stdlib ACL-write langsung di luar sandbox eksekusi | Buka write-only berhasil; tanpa pemanggilan SkillSpector | 0.040 |
| 024 | Versi final, Git status/diff, pemeriksaan `.env`/`.venv` | Lolos (exit 0); checkout yang ditracked tidak berubah, termasuk `uv.lock`; `.env` tidak ada | 0.294 |

Percobaan ulang instal mengubah konteks izin eksekusi, bukan resep atau source. Lint dan formatting berjalan independen saat seleksi unit berjalan.

Script setup dan pemeriksaan awal persis:

Receipt 004:

```bash
set -e
uv venv --python 3.12 .venv
source .venv/bin/activate
make install-dev
```

Receipt 005:

```bash
set -e
source .venv/bin/activate
make install-dev
```

Receipt 006:

```bash
source .venv/bin/activate
make test-unit
```

Receipt 007:

```bash
source .venv/bin/activate
make lint
```

Receipt 008:

```bash
source .venv/bin/activate
make format-check
```

Perintah unit penuh diperluas menjadi:

```text
pytest -m "not integration and not provider" tests/
collected 21267 items / 258 deselected / 21009 selected
4 failed, 20909 passed, 41 skipped, 258 deselected, 4 xfailed,
1060 warnings, 51 errors in 582.68s (0:09:42)
make: *** [test-unit] Error 1
```

Peringatan mencakup marker `pytest.mark.timeout` yang tidak terdaftar. Batas luar 900-detik run ini berasal dari wrapper observasi; marker saja bukan bukti bahwa timeout tes individual sedang aktif.

## Atribusi kegagalan dan kontrol

Semua 51 error setup di `tests/unit/test_tp4_openai_http.py` gagal saat mengikat server HTTP fixture ke `127.0.0.1`, dengan `PermissionError: [Errno 1] Operation not permitted`. Fixture ini menggunakan stub HTTP lokal dan konfigurasi provider sintetis. Ini bukan tes penerimaan live-provider.

Tiga kegagalan di `tests/test_batch_scan_security.py` memiliki penolakan bind socket lokal yang sama di multiprocessing manager, diikuti oleh `EOFError` atau assertion manager-start yang hilang:

- `test_worker_timeout_kills_scan_and_releases_pool_capacity`
- `test_process_pool_shares_slots_and_cancels_waiting_owner`
- `test_api_pool_manager_stops_when_supervisor_dies`

Observer meminta satu kontrol terfokus dengan source, virtual environment, environment allowlist, dan batas 450-detik yang sama, hanya mengubah konteks izin sandbox eksekusi. Script persis:

```bash
source .venv/bin/activate
pytest -q tests/test_batch_scan_security.py::test_worker_timeout_kills_scan_and_releases_pool_capacity tests/test_batch_scan_security.py::test_process_pool_shares_slots_and_cancels_waiting_owner tests/test_batch_scan_security.py::test_api_pool_manager_stops_when_supervisor_dies tests/unit/test_suppression.py::test_dump_baseline_accepts_acl_write_grant_without_mode_write_bits tests/unit/test_tp4_openai_http.py
```

Kutipan output:

```text
FAILED tests/unit/test_suppression.py::test_dump_baseline_accepts_acl_write_grant_without_mode_write_bits
1 failed, 54 passed in 155.75s (0:02:35)
```

Ketiga kasus multiprocessing dan semua 51 kasus loopback HTTP pulih. Ini mendukung atribusi hasil asli ke pembatasan sandbox eksekusi. Ini tidak mengubah target unit penuh asli menjadi lolos; target lengkap tidak dijalankan ulang di luar sandbox.

Kasus macOS yang tersisa dapat direproduksi di kedua run: `tests/unit/test_suppression.py::test_dump_baseline_accepts_acl_write_grant_without_mode_write_bits`. Ia membuat baseline dengan mode `0444`, menambahkan grant ACL write user, lalu memanggil `dump_baseline`. Panggilan gagal di [`suppression.py:801`](https://github.com/NVIDIA/SkillSpector/blob/3fb77b4cc9a97724481a6745157efcbfb20e2f32/src/skillspector/suppression.py#L801):

```text
descriptor = os.open(absolute.name, flags, dir_fd=directory_fd)
PermissionError: [Errno 13] Permission denied: 'baseline.yaml'
```

Kontrol file temporary terpisah menerapkan mode dan grant ACL yang sama, lalu memanggil `os.open(output, os.O_WRONLY)` langsung tanpa SkillSpector. Berhasil:

```text
0: user:CURRENT_USER allow write
Direct stdlib os.open(O_WRONLY): SUCCESS
```

Host dapat menghormati grant ACL ini untuk buka write-only langsung. Path produksi tambahan menggunakan `O_NONBLOCK`, `O_NOFOLLOW`, dan deskriptor direktori; perbedaan tersebut dan fixture tes tidak diisolasi lebih jauh. Selidiki path penulisan baseline/test macOS sebelum mengklaim kegagalan sebagai keterbatasan ACL host umum atau root cause produk terkonfirmasi. Tidak ada perbaikan runtime yang dicoba dalam observasi ini.

## Batasan yang tersisa

- **Lolos:** penemuan panduan, instalasi pengembangan uv segar setelah percobaan ulang jaringan, lint, pemeriksaan format non-modifikasi, dan pemeriksaan file yang ditracked akhir.
- **Gagal:** target unit penuh asli dan satu kasus ACL macOS persisten kontrol terfokus. Tidak ada pemeriksaan yang mencapai timeout yang dideklarasikan.
- **Tidak dijalankan:** `make test`, target integrasi/live-provider, coverage, Docker, pemeriksaan ekstensi Node, pekerjaan CI lain, fallback pip, path OS/Python lain, dan clone HTTPS. Tidak ada pengiriman penuh atau lolos CI yang diklaim.
- **Batas pengiriman:** `CONTRIBUTING.md` tetap mengharuskan `make test`, termasuk tes integrasi. Observasi ini tidak menyediakan bukti integrasi dan tidak menetapkan kebijakan penggantian/penyerahan yang disetujui. Maintainer harus menyelesaikan validasi yang hilang; pemeriksaan awal tidak mengotorisasi pengecualian unit-only.
- **Batas reproduktibilitas:** versi sumber dan alat di atas dicatat, tapi exact agent/client build tidak tersedia. Ini satu tugas yang diamati, bukan benchmark model-pinned atau bukti keberhasilan agen umum. Tidak ada pengambilan jaringan yang dilakukan; eksklusi marker tidak membuktikan akses jaringan nol.
- **Batas revisi:** observasi ini mendahului catatan troubleshooting sandbox PR ini dan dokumen validasi. Jalankan ulang setelah perubahan setup, perintah, dependensi, atau alur kerja kontribusi. Penemuan tipe kontribusi yang lebih luas berada di luar tugas ini, dan pemeriksaan rilis historis tidak digunakan ulang sebagai bukti kandidat.