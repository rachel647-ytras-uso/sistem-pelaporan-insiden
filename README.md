# SENTINEL — Sistem Pelaporan Insiden Keamanan

Tugas UAS Keamanan Sistem Informasi — Farhana Alhabsyi (246250094)

Sistem web untuk melaporkan dan menangani insiden keamanan siber di sebuah organisasi,
dengan 3 role: **User** (pelapor), **Admin** (penangan), **Super admin** (kelola akun, log, dan peringatan).

## Teknologi
Python 3.11 · Flask 3 (Blueprint, Jinja2, session, CSRFProtect) · MySQL 8 · PyMySQL ·
Flask-WTF · cryptography (Fernet) · pyotp (TOTP 2FA) · qrcode

## Fitur keamanan

| Kategori | Penerapan |
|---|---|
| Arsitektur | Validasi di frontend (batas panjang, tipe input) **dan** validasi ulang di backend; database hanya diakses akun `app_insiden` (SELECT/INSERT/UPDATE) |
| SQL Injection | 100% parameterized query (`%s`) |
| XSS | Auto-escape Jinja2 + Content-Security-Policy tanpa script inline |
| CSRF | Token CSRF di semua formulir POST (CSRFProtect) + pengecekan Referer di HTTPS; logout hanya lewat POST |
| Broken Access Control / IDOR | Decorator `role_required`; user hanya bisa membuka laporannya sendiri; percobaan ditolak (403), dicatat, dan memicu peringatan |
| Password | Hash scrypt; kebijakan password kuat (12+ karakter, huruf besar/kecil, angka, simbol, tidak mengandung username) |
| 2FA | TOTP (Google Authenticator), **wajib** untuk admin & super admin; kode tidak bisa dipakai ulang (anti replay); kunci 2FA disimpan terenkripsi |
| Brute force | Akun dikunci 15 menit setelah 5x gagal (dikunci per baris `SELECT … FOR UPDATE`, aman dari serangan paralel); IP diblokir 15 menit setelah 10x gagal |
| User enumeration | Pesan login gagal selalu sama; waktu respons disamakan dengan hash palsu |
| Enkripsi data | HTTPS (TLS); isi laporan & catatan admin dienkripsi Fernet (AES-128 + HMAC) di database |
| Sesi | Cookie `Secure`, `HttpOnly`, `SameSite=Lax`; keluar otomatis 30 menit diam / 8 jam total; sesi diikat ke browser; sesi lama gugur saat password/role berubah |
| Transaksi | Context manager `transaksi()`: COMMIT kalau berhasil, ROLLBACK kalau gagal (ACID) |
| Header keamanan | CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy, Permissions-Policy, Cache-Control no-store; versi server disembunyikan |
| Error | Mode debug mati; halaman error kustom tanpa detail teknis |
| Audit log | Waktu milidetik + zona waktu, user, user ID, IP, browser/perangkat; login berhasil/gagal, tambah, ubah, **dan lihat** data |
| Alerting | Email otomatis (Gmail SMTP SSL) + halaman Peringatan: login gagal berulang, akun dikunci, IP diblokir, lonjakan gagal login, login dari perangkat baru, akses tidak sah, perubahan hak akses, ganti password, reset 2FA |

## Cara menjalankan (instalasi baru)
1. `python -m venv venv` lalu `venv\Scripts\activate`
2. `pip install -r requirements.txt`
3. Jalankan `database/schema.sql` di MySQL Workbench (akun root)
4. Buat akun MySQL `app_insiden` dengan hak `SELECT, INSERT, UPDATE` saja
5. `python buat_kunci.py` → salin hasilnya ke `.env` (contoh lengkap di `.env.example`)
6. `python buat_akun.py` untuk membuat super admin pertama
7. `python app.py`, lalu buka **https://127.0.0.1:5000**
   (sertifikat buatan sendiri: klik *Advanced → Continue*)

## Upgrade dari versi 1
1. Jalankan `database/migrasi_v2.sql` di Workbench (sekali saja)
2. Tambahkan `ENCRYPTION_KEY` dan pengaturan email ke `.env`
3. `pip install -r requirements.txt`
4. `python migrasi_enkripsi.py` (mengenkripsi laporan lama)

## Perawatan komponen
Cek library yang perlu diperbarui secara berkala: `pip list --outdated`.

## Penggunaan AI
Sistem ini dibangun dengan bantuan AI (Claude) sebagai pemandu. Setiap bagian dipelajari,
dijalankan, dan diuji, termasuk 58 skenario uji fitur dan serangan.
