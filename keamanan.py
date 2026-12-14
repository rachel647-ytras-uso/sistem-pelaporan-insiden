"""Fungsi-fungsi keamanan: enkripsi, kebijakan password, blokir IP, dan peringatan email."""
import os
import re
import smtplib
import ssl
import threading
import json
import urllib.parse
import urllib.request
from datetime import timedelta
from email.message import EmailMessage

from cryptography.fernet import Fernet, InvalidToken
from werkzeug.security import generate_password_hash

from db import get_db, sekarang, TZ_LABEL

# ---------------------------------------------------------------------
# 1. ENKRIPSI DATA SENSITIF DI DATABASE
#    Isi laporan, catatan admin, dan kunci 2FA disimpan terenkripsi (Fernet:
#    AES-128-CBC + HMAC-SHA256). Kalau database bocor, isinya tidak terbaca
#    tanpa ENCRYPTION_KEY yang hanya ada di file .env.
# ---------------------------------------------------------------------
_kunci = os.getenv("ENCRYPTION_KEY")
if not _kunci:
    raise RuntimeError("ENCRYPTION_KEY belum diisi di file .env")
_fernet = Fernet(_kunci.encode())


def enkripsi(teks):
    if teks is None:
        return None
    return _fernet.encrypt(teks.encode("utf-8")).decode("ascii")


def dekripsi(token):
    if token is None:
        return None
    try:
        return _fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeEncodeError):
        # Data lama (sebelum migrasi) yang belum terenkripsi
        return token


# ---------------------------------------------------------------------
# 2. KEBIJAKAN PASSWORD
# ---------------------------------------------------------------------
def cek_kekuatan_password(password, username=""):
    """Mengembalikan daftar kekurangan password. Kosong = password kuat."""
    kurang = []
    if len(password) < 12:
        kurang.append("minimal 12 karakter")
    if not re.search(r"[a-z]", password):
        kurang.append("ada huruf kecil")
    if not re.search(r"[A-Z]", password):
        kurang.append("ada huruf besar")
    if not re.search(r"\d", password):
        kurang.append("ada angka")
    if not re.search(r"[^A-Za-z0-9]", password):
        kurang.append("ada simbol")
    if username and username.lower() in password.lower():
        kurang.append("tidak boleh mengandung username")
    return kurang


# Hash palsu untuk menyamakan waktu respons saat username tidak ada
# (mencegah penyerang menebak username dari lamanya respons / timing attack).
HASH_PALSU = generate_password_hash("password-palsu-untuk-menyamakan-waktu")


# ---------------------------------------------------------------------
# 3. BLOKIR SEMENTARA PER ALAMAT IP (rate limiting)
# ---------------------------------------------------------------------
BATAS_GAGAL_IP = int(os.getenv("BATAS_GAGAL_IP", "10"))
JENDELA_IP = timedelta(minutes=int(os.getenv("JENDELA_IP_MENIT", "15")))
AKSI_GAGAL = ("login_gagal", "2fa_gagal")


def jumlah_gagal_ip(ip):
    """Berapa kali IP ini gagal login dalam 15 menit terakhir."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS n FROM log_aktivitas "
                "WHERE ip_address = %s AND aksi IN (%s, %s) AND created_at >= %s",
                (ip, *AKSI_GAGAL, sekarang() - JENDELA_IP),
            )
            return cur.fetchone()["n"]
    finally:
        conn.close()


def ip_diblokir(ip):
    return jumlah_gagal_ip(ip) >= BATAS_GAGAL_IP


def jumlah_gagal_global(menit=5):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS n FROM log_aktivitas "
                "WHERE aksi IN (%s, %s) AND created_at >= %s",
                (*AKSI_GAGAL, sekarang() - timedelta(minutes=menit)),
            )
            return cur.fetchone()["n"]
    finally:
        conn.close()


# ---------------------------------------------------------------------
# 4. PERINGATAN (ALERT) + EMAIL
# ---------------------------------------------------------------------
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
NAMA_SISTEM = os.getenv("NAMA_SISTEM", "SENTINEL")
EMAIL_AKTIF = bool(SMTP_USER and SMTP_PASSWORD)


def _email_superadmin(cur):
    cur.execute(
        "SELECT email FROM users WHERE role = 'superadmin' AND is_active = TRUE "
        "AND email IS NOT NULL AND email <> ''"
    )
    return [r["email"] for r in cur.fetchall()]


def _email_user(cur, user_id):
    cur.execute("SELECT email FROM users WHERE id = %s", (user_id,))
    r = cur.fetchone()
    return [r["email"]] if r and r["email"] else []


def sudah_ada_peringatan(judul, menit=10, untuk_user_id=None):
    """Mencegah peringatan yang sama dikirim berulang-ulang (anti spam)."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM peringatan WHERE judul = %s AND created_at >= %s "
                "AND (untuk_user_id <=> %s) LIMIT 1",
                (judul, sekarang() - timedelta(minutes=menit), untuk_user_id),
            )
            return cur.fetchone() is not None
    finally:
        conn.close()


def kirim_peringatan(tingkat, judul, pesan, untuk_user_id=None,
                     ke_pemilik=False, ke_superadmin=False):
    """Simpan peringatan ke database lalu kirim email di latar belakang.

    tingkat: 'info' | 'tinggi' | 'kritis'
    ke_pemilik: kirim ke email pemilik akun (untuk_user_id)
    ke_superadmin: kirim ke semua super admin aktif
    """
    waktu = sekarang()
    conn = get_db()
    try:
        with conn.cursor() as cur:
            tujuan = []
            if ke_pemilik and untuk_user_id:
                tujuan += _email_user(cur, untuk_user_id)
            if ke_superadmin:
                tujuan += _email_superadmin(cur)
            tujuan = sorted(set(tujuan))

            if not tujuan:
                status = "tanpa_email"
            elif not EMAIL_AKTIF:
                status = "simulasi"
            else:
                status = "antri"

            cur.execute(
                "INSERT INTO peringatan (tingkat, judul, pesan, untuk_user_id, "
                "email_tujuan, status_email, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (tingkat, judul[:150], pesan[:600], untuk_user_id,
                 ", ".join(tujuan)[:600] or None, status, waktu),
            )
            peringatan_id = cur.lastrowid
        conn.commit()
    finally:
        conn.close()

    if status == "antri":
        threading.Thread(
            target=_kirim_email,
            args=(peringatan_id, tujuan, tingkat, judul, pesan, waktu),
            daemon=True,
        ).start()


def _kirim_email(peringatan_id, tujuan, tingkat, judul, pesan, waktu):
    label = {"info": "INFO", "tinggi": "PENTING", "kritis": "KRITIS"}[tingkat]
    msg = EmailMessage()
    msg["Subject"] = f"[{NAMA_SISTEM}] [{label}] {judul}"
    msg["From"] = f"{NAMA_SISTEM} Security <{SMTP_USER}>"
    msg["To"] = SMTP_USER
    msg["Bcc"] = ", ".join(tujuan)
    msg.set_content(
        f"{judul}\n\n{pesan}\n\n"
        f"Waktu: {waktu.strftime('%d/%m/%Y %H:%M:%S')} {TZ_LABEL}\n\n"
        f"Jika ini bukan Anda, segera ganti password dan hubungi super admin.\n"
        f"Email ini dikirim otomatis oleh {NAMA_SISTEM}. Jangan membalas email ini."
    )
    status = "terkirim"
    try:
        konteks = ssl.create_default_context()
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=konteks, timeout=15) as smtp:
            smtp.login(SMTP_USER, SMTP_PASSWORD)
            smtp.send_message(msg)
    except Exception:
        status = "gagal"
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute("UPDATE peringatan SET status_email = %s WHERE id = %s",
                            (status, peringatan_id))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


# ---------------------------------------------------------------------
# 5. MEMBACA NAMA BROWSER & SISTEM OPERASI DARI USER-AGENT
# ---------------------------------------------------------------------
def ringkas_perangkat(ua):
    if not ua:
        return "Tidak diketahui"
    browser = "Browser lain"
    for pola, nama in ((r"Edg/(\d+)", "Edge"), (r"OPR/(\d+)", "Opera"),
                       (r"Chrome/(\d+)", "Chrome"), (r"Firefox/(\d+)", "Firefox"),
                       (r"Version/(\d+).*Safari", "Safari"), (r"curl/([\d.]+)", "curl"),
                       (r"python-requests/([\d.]+)", "python-requests")):
        m = re.search(pola, ua)
        if m:
            browser = f"{nama} {m.group(1)}"
            break
    os_ = "OS lain"
    for pola, nama in (("Windows", "Windows"), ("Android", "Android"),
                       ("iPhone", "iPhone"), ("iPad", "iPad"),
                       ("Mac OS", "macOS"), ("Linux", "Linux")):
        if pola in ua:
            os_ = nama
            break
    return f"{browser} · {os_}"


# ---------------------------------------------------------------------------
# Captcha (Google reCAPTCHA v2 "Saya bukan robot")
# ---------------------------------------------------------------------------
RECAPTCHA_SITE_KEY = os.getenv("RECAPTCHA_SITE_KEY", "")
RECAPTCHA_SECRET_KEY = os.getenv("RECAPTCHA_SECRET_KEY", "")
CAPTCHA_AKTIF = bool(RECAPTCHA_SITE_KEY and RECAPTCHA_SECRET_KEY)


def perlu_captcha(ip):
    """Captcha wajib untuk pengunjung dari internet.
    Akses langsung dari laptop server sendiri (127.0.0.1) tidak perlu captcha."""
    return CAPTCHA_AKTIF and ip not in ("127.0.0.1", "::1")


def verifikasi_captcha(token, ip):
    """Tanya ke Google: apakah kotak 'Saya bukan robot' benar-benar dicentang manusia?"""
    if not token or len(token) > 4000:
        return False
    data = urllib.parse.urlencode({
        "secret": RECAPTCHA_SECRET_KEY,
        "response": token,
        "remoteip": ip or "",
    }).encode()
    try:
        with urllib.request.urlopen("https://www.google.com/recaptcha/api/siteverify",
                                    data=data, timeout=5) as resp:
            hasil = json.loads(resp.read().decode())
    except Exception:
        return False  # Google tidak bisa dihubungi -> tolak (lebih aman daripada meloloskan)
    return hasil.get("success") is True
