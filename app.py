"""SENTINEL — Sistem Pelaporan Insiden Keamanan.

File utama: konfigurasi keamanan, header keamanan, halaman error, dan
pendaftaran semua halaman (blueprint).
"""
import os
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, redirect, url_for, session, render_template, request
from flask_wtf.csrf import CSRFProtect, CSRFError

load_dotenv()

from db import get_db, TZ_LABEL, catat_log            # noqa: E402
from keamanan import ringkas_perangkat, NAMA_SISTEM   # noqa: E402

SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY di .env kosong atau terlalu pendek (minimal 32 karakter).")

PAKAI_HTTPS = os.getenv("USE_HTTPS", "1") == "1"

app = Flask(__name__)

import ipaddress
class IPAsliCloudflare:
    """Ambil IP pengunjung asli dari header Cloudflare.
    Hanya dipercaya kalau permintaan datang dari tunnel lokal (127.0.0.1)."""
    def __init__(self, aplikasi):
        self.aplikasi = aplikasi

    def __call__(self, environ, start_response):
        ip_cf = environ.get("HTTP_CF_CONNECTING_IP", "").strip()
        if ip_cf and environ.get("REMOTE_ADDR") in ("127.0.0.1", "::1"):
            try:
                environ["REMOTE_ADDR"] = str(ipaddress.ip_address(ip_cf))
            except ValueError:
                pass
        return self.aplikasi(environ, start_response)
    
app.wsgi_app = IPAsliCloudflare(app.wsgi_app)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_NAME="sentinel_sesi",
    SESSION_COOKIE_HTTPONLY=True,           # cookie tidak bisa dibaca JavaScript (anti XSS)
    SESSION_COOKIE_SAMESITE="Lax",          # cookie tidak ikut terkirim dari website lain
    SESSION_COOKIE_SECURE=PAKAI_HTTPS,      # cookie hanya lewat HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),   # keluar otomatis kalau 30 menit diam
    WTF_CSRF_TIME_LIMIT=60 * 60,
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,     # tolak kiriman lebih dari 1 MB
    JSON_SORT_KEYS=False,
)

csrf = CSRFProtect(app)                     # token CSRF wajib di SEMUA formulir POST

from rute_auth import bp as auth_bp               # noqa: E402
from rute_laporan import bp as laporan_bp         # noqa: E402
from rute_superadmin import bp as superadmin_bp   # noqa: E402

app.register_blueprint(auth_bp)
app.register_blueprint(laporan_bp)
app.register_blueprint(superadmin_bp)


# ---------------------------------------------------------------------
# Header keamanan di setiap respons
# ---------------------------------------------------------------------
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@app.after_request
def header_keamanan(resp):
    resp.headers["Content-Security-Policy"] = CSP                  # batasi sumber script (anti XSS)
    resp.headers["X-Frame-Options"] = "DENY"                       # anti clickjacking
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"     # Referer hanya untuk situs sendiri (dibutuhkan cek CSRF di HTTPS)
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.path.startswith("/static/"):
        # Halaman tidak disimpan di cache: setelah logout, tombol Back tidak menampilkan data
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        resp.headers["Pragma"] = "no-cache"
    if 300 <= resp.status_code < 400:
        # Halaman pengalihan cukup header Location saja, tanpa isi HTML (temuan ZAP "Big Redirect")
        resp.set_data(b"")
    return resp


# ---------------------------------------------------------------------
# Data & filter untuk template
# ---------------------------------------------------------------------
@app.context_processor
def data_umum():
    belum_dibaca = 0
    if session.get("role") == "superadmin":
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM peringatan WHERE dibaca = FALSE")
                belum_dibaca = cur.fetchone()["n"]
        finally:
            conn.close()
    return {"NAMA_SISTEM": NAMA_SISTEM, "TZ_LABEL": TZ_LABEL,
            "peringatan_baru": belum_dibaca}


@app.template_filter("waktu")
def f_waktu(dt):
    return dt.strftime("%d/%m/%Y %H:%M") if dt else "—"


@app.template_filter("waktu_ms")
def f_waktu_ms(dt):
    return (dt.strftime("%d/%m/%Y %H:%M:%S.%f")[:-3] + f" {TZ_LABEL}") if dt else "—"


@app.template_filter("perangkat")
def f_perangkat(ua):
    return ringkas_perangkat(ua)


# ---------------------------------------------------------------------
# Halaman umum & halaman error (tanpa membocorkan detail teknis)
# ---------------------------------------------------------------------
@app.route("/")
def beranda():
    if "user_id" in session:
        return redirect(url_for("laporan.dashboard"))
    return redirect(url_for("auth.login"))


def _halaman_error(kode, judul, pesan):
    return render_template("error.html", kode=kode, judul=judul, pesan=pesan), kode


@app.errorhandler(CSRFError)
def e_csrf(e):
    # Catat di log: formulir tanpa token sah = tanda pemalsuan permintaan / alat serang otomatis
    try:
        catat_log("csrf_ditolak", f"{request.method} {request.path} - {e.description}"[:255],
                  session.get("user_id"), session.get("username"))
    except Exception:
        pass
    return _halaman_error(400, "Formulir kedaluwarsa",
                          "Token keamanan formulir tidak valid atau sudah kedaluwarsa. "
                          "Muat ulang halaman lalu coba lagi.")


@app.errorhandler(400)
def e400(e):
    return _halaman_error(400, "Permintaan tidak valid", "Permintaan yang dikirim tidak dapat diproses.")


@app.errorhandler(403)
def e403(e):
    return _halaman_error(403, "Akses ditolak",
                          "Kamu tidak punya izin membuka halaman ini. Percobaan ini dicatat.")


@app.errorhandler(404)
def e404(e):
    return _halaman_error(404, "Halaman tidak ditemukan", "Alamat yang kamu buka tidak ada.")


@app.errorhandler(405)
def e405(e):
    return _halaman_error(405, "Metode tidak diizinkan", "Cara akses ke halaman ini tidak diizinkan.")


@app.errorhandler(413)
def e413(e):
    return _halaman_error(413, "Kiriman terlalu besar", "Data yang dikirim melebihi batas 1 MB.")


@app.errorhandler(500)
def e500(e):
    return _halaman_error(500, "Terjadi kesalahan sistem",
                          "Kesalahan sudah dicatat. Silakan coba beberapa saat lagi.")


def _konteks_https():
    """Sertifikat HTTPS lokal + jabat tangan TLS yang tidak memblokir server.

    Browser (Chrome/Edge) sering membuka koneksi cadangan yang diam. Tanpa
    do_handshake_on_connect=False, server bawaan Flask menunggu koneksi diam itu
    sehingga semua pengunjung lain tertahan (ERR_TIMED_OUT).
    """
    import ssl
    from werkzeug.serving import make_ssl_devcert

    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sertifikat")
    os.makedirs(folder, exist_ok=True)
    dasar = os.path.join(folder, "dev")
    if not (os.path.exists(dasar + ".crt") and os.path.exists(dasar + ".key")):
        make_ssl_devcert(dasar, host="127.0.0.1")

    class KonteksSSL(ssl.SSLContext):
        def wrap_socket(self, *args, **kwargs):
            kwargs["do_handshake_on_connect"] = False   # jabat tangan di thread masing-masing
            return super().wrap_socket(*args, **kwargs)

    ctx = KonteksSSL(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2        # tolak TLS versi lama
    ctx.load_cert_chain(dasar + ".crt", dasar + ".key")
    return ctx


if __name__ == "__main__":
    # Sembunyikan versi Werkzeug/Python di header "Server" (mencegah information disclosure)
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.server_version = NAMA_SISTEM
    WSGIRequestHandler.sys_version = ""

    # debug=False: halaman error tidak menampilkan kode program (mencegah kebocoran informasi)
    app.run(
        host="127.0.0.1",
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "0") == "1",
        threaded=True,
        ssl_context=_konteks_https() if PAKAI_HTTPS else None,
    )
