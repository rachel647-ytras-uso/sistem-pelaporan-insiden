"""Satpam di depan setiap halaman: cek login, cek akun, cek role."""
import hashlib
import time
from functools import wraps

from flask import session, redirect, url_for, flash, abort, request

from db import get_db, catat_log
from keamanan import kirim_peringatan, sudah_ada_peringatan

BATAS_SESI_MUTLAK = 8 * 60 * 60     # sesi paling lama 8 jam, walaupun aktif terus
ROLE_WAJIB_2FA = ("admin", "superadmin")
HALAMAN_BOLEH_TANPA_2FA = ("auth.atur_2fa", "auth.logout")

# Halaman login dipisah per role: setiap role punya pintunya sendiri
PINTU_LOGIN = {
    "user":       {"endpoint": "auth.login",            "judul": "Masuk sebagai User",
                   "sub": "Untuk pelapor insiden. Gunakan akun yang diberikan super admin."},
    "admin":      {"endpoint": "auth.login_admin",      "judul": "Masuk sebagai Admin",
                   "sub": "Khusus tim IT yang menangani laporan."},
    "superadmin": {"endpoint": "auth.login_superadmin", "judul": "Masuk sebagai Super Admin",
                   "sub": "Khusus pengelola akun dan keamanan sistem."},
}


def url_login(role=None):
    """Alamat halaman login yang sesuai role (default: login user)."""
    return url_for(PINTU_LOGIN.get(role, PINTU_LOGIN["user"])["endpoint"])


def sidik_browser():
    """Sidik jari sederhana browser (hash User-Agent) untuk mengikat sesi."""
    ua = request.user_agent.string or ""
    return hashlib.sha256(ua.encode()).hexdigest()[:32]


def _usir(pesan):
    tujuan = url_login(session.get("role"))
    session.clear()
    flash(pesan, "info")
    return redirect(tujuan)


def login_required(f):
    """Satpam 1: harus sudah login, akun masih aktif, dan sesi masih sah."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu.", "info")
            return redirect(url_for("auth.login"))

        # Sesi dicuri dan dipakai di browser lain? -> tolak
        if session.get("sidik") != sidik_browser():
            catat_log("sesi_ditolak", "sidik browser berubah (kemungkinan sesi dicuri)",
                      session.get("user_id"), session.get("username"))
            return _usir("Sesi tidak valid. Silakan login kembali.")

        # Batas umur sesi mutlak
        if time.time() - session.get("login_pada", 0) > BATAS_SESI_MUTLAK:
            return _usir("Sesi sudah terlalu lama. Silakan login kembali.")

        # Cek ulang ke database, jangan cuma percaya kartu
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT role, is_active, sesi_versi, totp_aktif FROM users WHERE id = %s",
                    (session["user_id"],),
                )
                user = cur.fetchone()
        finally:
            conn.close()

        if user is None or not user["is_active"]:
            return _usir("Sesi berakhir. Silakan login kembali.")

        # Password diganti / akun diubah super admin -> semua sesi lama gugur
        if user["sesi_versi"] != session.get("sesi_versi"):
            return _usir("Akun kamu baru saja diperbarui. Silakan login kembali.")

        session["role"] = user["role"]
        session["totp_aktif"] = bool(user["totp_aktif"])

        # Admin & super admin WAJIB memakai 2FA
        if (user["role"] in ROLE_WAJIB_2FA and not user["totp_aktif"]
                and request.endpoint not in HALAMAN_BOLEH_TANPA_2FA):
            flash("Akun admin dan super admin wajib mengaktifkan 2FA terlebih dahulu.", "info")
            return redirect(url_for("auth.atur_2fa"))

        return f(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """Satpam 2: hanya role tertentu yang boleh masuk."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if session.get("role") not in roles:
                catat_log("akses_ditolak",
                          f"role {session.get('role')} mencoba membuka {request.path}",
                          session.get("user_id"), session.get("username"))
                judul = f"Percobaan akses tidak sah oleh {session.get('username')}"
                if not sudah_ada_peringatan(judul, menit=10):
                    kirim_peringatan(
                        "tinggi", judul,
                        f"Akun {session.get('username')} (role {session.get('role')}) mencoba "
                        f"membuka halaman {request.path} yang bukan haknya, "
                        f"dari IP {request.remote_addr}.",
                        ke_superadmin=True,
                    )
                abort(403)
            return f(*args, **kwargs)
        return login_required(wrapper)
    return decorator
