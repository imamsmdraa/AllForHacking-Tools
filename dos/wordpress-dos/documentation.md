# wp_dos.py — Stress Tester Khusus WordPress

Skrip satu file untuk menguji ketahanan situs WordPress. Vektor serangan dipilih otomatis dari hasil probing, konkurensi dikalibrasi sendiri, dan beban disesuaikan saat berjalan.

## Kebutuhan

- Python 3.8+
- `pip install requests`
- Linux/macOS (atau WSL)

## Instalasi

```bash
pip install requests
chmod +x wp_dos.py
```

## Pemakaian Dasar

```bash
python3 wp_dos.py --url https://TARGET
```

Hanya `--url` yang wajib. Sisanya punya nilai default (60 detik, 200 thread).

## Langkah yang Disarankan

**1. Profil dulu, tanpa serangan**

```bash
python3 wp_dos.py --url https://TARGET --dry-run
```

Perhatikan `server`, `cdn`, `cache`, dan daftar vektor `HIDUP`/`mati`. Kalau semua mati, target bukan WordPress atau sedang down.

**2. Uji ringan, lalu naik**

```bash
python3 wp_dos.py --url https://TARGET --max-threads 100 --duration 60
python3 wp_dos.py --url https://TARGET --max-threads 300 --duration 90
```

Naikkan hanya kalau rasio gagal di bawah 5%.

**3. Pilih vektor spesifik**

```bash
python3 wp_dos.py --url https://TARGET --mode xmlrpc --multicall 400 --max-threads 150
python3 wp_dos.py --url https://TARGET --mode ajax --max-threads 300 --duration 180
```

## Vektor Serangan

| Vektor | Keterangan | Biaya di server |
|---|---|---|
| `xmlrpc` | `system.multicall`, ratusan hash password per request | sangat tinggi |
| `ajax` | `admin-ajax.php`, selalu lewat cache | tinggi |
| `cron` | `wp-cron.php`, memicu cron tiap hit | tinggi |
| `search` | `?s=`, query LIKE ke database | sedang |
| `login` | `wp-login.php`, memaksa bcrypt | tinggi |
| `rest` | `wp-json/wp/v2/posts`, serialisasi besar | sedang |
| `comments` | `wp-comments-post.php`, tulis ke DB | sedang |
| `slowbody` | Kirim body menetes, tahan proses | rendah bandwidth |
| `auto` | Pilih dan bobot otomatis (default) | — |

## Opsi

| Opsi | Default | Fungsi |
|---|---|---|
| `--url` | wajib | Target |
| `--duration` | 60 | Detik. Pakai angka besar (3600) untuk jalan lama |
| `--max-threads` | 200 | Batas atas worker |
| `--multicall` | 200 | Jumlah panggilan per request xmlrpc |
| `--proxies FILE` | — | Daftar proxy, satu per baris |
| `--origin IP` | — | Tembus CDN ke IP asli |
| `--mode` | auto | Paksa satu vektor |
| `--timeout` | 15 | Detik per request |
| `--dry-run` | off | Profiling saja |
| `--json FILE` | — | Simpan laporan JSON |
| `--insecure` | off | Abaikan sertifikat TLS |

## Membaca Hasil

| Tanda | Arti | Tindakan |
|---|---|---|
| `508` | Batas resource hosting | Pertahankan, jangan naikkan |
| `403` banyak | WAF memblokir | Pakai `--proxies` |
| `503` cepat | Batas koneksi per IP | Kurangi thread |
| `502` | Worker PHP habis | Tambah durasi |
| latensi naik, gagal 0% | Server tertekan | Naikkan satu langkah |

Keputusan akhir: rasio gagal >40% = **DOWN**, 15–40% = tertekan, <15% = masih hidup.

## Catatan

- `--max-threads` pada `slowbody` berarti jumlah socket. Jalankan `ulimit -n 4096` dulu.
- `--duration 0` bukan tanpa batas — pakai angka besar.
- Satu IP punya jatah koneksi kecil di semua server modern. Untuk benar-benar menjatuhkan, gunakan `--proxies` atau beberapa VPS.
- Jalankan di luar jam sibuk dan beri tahu pengelola server.
- Hentikan dengan `Ctrl+C`; laporan tetap dicetak.

## Troubleshooting

| Masalah | Solusi |
|---|---|
| `xmlrpc mati` | XML-RPC dinonaktifkan, pakai `--mode ajax` |
| `gagal konek` | Cek URL, DNS, dan koneksi internet |
| Semua vektor mati | Target bukan WordPress atau di balik proteksi ketat |
| Proses menggantung | `pkill -f wp_dos.py` |
| RPS tinggi tapi situs normal | Cache menyerap beban, pakai `--origin IP` |