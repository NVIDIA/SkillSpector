# Pengalihan Sumber Dependensi

> **Bahasa:** Dokumentasi ini dalam Bahasa Indonesia · English version [here](../DEPENDENCY_SOURCE_REDIRECTION.md)

SkillSpector melaporkan finding HIGH SC10 yang deterministik ketika konten skill menambahkan atau mengganti sumber pengelola paket, atau ketika tujuan tidak dapat diselesaikan dari penugasan lokal sederhana. Ini membuat perubahan batas kepercayaan dependensi eksplisit tanpa menilai reputasi tujuan.

## Ekosistem dan permukaan yang didukung

| Ekosistem | Konfigurasi langsung | Perintah dan lingkungan | Konfigurasi yang dihasilkan |
|---|---|---|---|
| npm | `.npmrc` registry dan registry cakupan | `npm config set`, `NPM_CONFIG_REGISTRY` | `.npmrc` heredoc |
| Yarn | `.yarnrc`, `.yarnrc.yml` | `yarn config set` | heredoc konfigurasi Yarn |
| pip | `pip.conf`, `pip.ini` | flag indeks, `pip config set`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL` | heredoc konfigurasi pip |
| Poetry | sumber `pyproject.toml` | `poetry source add`, konfigurasi repositori | heredoc `pyproject.toml` |
| Maven | repositori dan cermin `settings.xml`, `pom.xml` | pengoveran repositori CLI Maven | heredoc XML Maven |
| Cargo | sumber dan registry `.cargo/config`, `.cargo/config.toml` | variabel lingkungan indeks registry Cargo | heredoc konfigurasi Cargo |

Perintah dalam skrip yang dapat dieksekusi dan tangkapan Markdown bahasa shell adalah permukaan pemindaian yang dapat ditindaklanjuti. Prosa penjelasan, komentar, dan tangkapan non-shell tidak menciptakan finding SC10.

## Bukti

Setiap finding mencatat ekosistem, operasi tambah/ganti, permukaan konfigurasi, cakupan, tujuan, dan apakah tujuan diselesaikan. Variabel literal sederhana yang didefinisikan dalam file yang sama diselesaikan tanpa mengevaluasi kode shell. Tujuan dinamis dilaporkan sebagai `unresolved` daripada diabaikan.

Kredensial dan nilai kueri sensitif yang disematkan dalam URL disunting dari finding dan setiap format laporan. Analisis tidak pernah mencatat kredensial, mengeksekusi konfigurasi, atau menghubungi tujuan.

## Model kepercayaan

Default publik kanonis disematkan ke dalam analisis hanya untuk menghindari pelaporan default yang tidak berubah sebagai pengalihan. Setiap tujuan lain yang diselesaikan dilaporkan secara seragam: SkillSpector tidak memelihara allowlist organisasi, menyimpulkan apakah host publik atau pribadi, melakukan resolusi DNS, atau melakukan panggilan jaringan/reputasi.

SC10 tetap HIGH melalui meta-analisis LLM opsional. Baseline yang dipilih pengguna secara eksplisit mempertahankan kemampuan yang ada untuk menekan finding yang ditinjau.
