"""Halaman autentikasi: login, verifikasi 2FA, logout, atur 2FA, ganti password."""
import io
import time
import hmac
import os
from datetime import timedelta

import pyotp
import qrcode
import qrcode.image.svg
from flask import Blueprint, render_template, redirect, url_for, flash, session, request
from werkzeug.security import check_password_hash, generate_password_hash

from auth import login_required, sidik_browser, PINTU_LOGIN, url_login
from db import transaksi, catat_log, sekarang, info_klien
from form import LoginForm, KodeForm, GantiPasswordForm
from keamanan import (
    HASH_PALSU, BATAS_GAGAL_IP, NAMA_SISTEM, enkripsi, dekripsi, ip_diblokir,
    jumlah_gagal_ip, jumlah_gagal_global, kirim_peringatan, sudah_ada_peringatan,
    cek_kekuatan_password, ringkas_perangkat,
)

bp = Blueprint("auth", __name__)

MAKS_GAGAL = int(os.getenv("MAKS_GAGAL", "5"))
LAMA_KUNCI = timedelta(minutes=int(os.getenv("LAMA_KUNCI_MENIT", "15")))
BATAS_WAKTU_2FA = 5 * 60          # halaman kode 2FA berlaku 5 menit
PESAN_GAGAL = "Username atau password salah."


# ---------------------------------------------------------------------
# Fungsi bantu
# ---------------------------------------------------------------------
def _pantau_ip(ip):
    """Setelah ada kegagalan: cek apakah IP perlu diblokir / ada lonjakan serangan."""
    if jumlah_gagal_ip(ip) >= BATAS_GAGAL_IP:
        judul = f"IP {ip} diblokir sementara"
        if not sudah_ada_peringatan(judul, menit=15):
            kirim_peringatan(
                "kritis", judul,
                f"Alamat IP {ip} gagal login {BATAS_GAGAL_IP} kali atau lebih dalam 15 menit "
                f"dan diblokir sementara. Kemungkinan serangan brute force.",
                ke_superadmin=True,
            )
    total = jumlah_gagal_global(menit=5)
    if total >= 15:
        judul = "Lonjakan percobaan login gagal"
        if not sudah_ada_peringatan(judul, menit=10):
            kirim_peringatan(
                "kritis", judul,
                f"Terdeteksi {total} percobaan login gagal dalam 5 menit terakhir di seluruh sistem.",
                ke_superadmin=True,
            )


def _catat_gagal(user, alasan, aksi="login_gagal"):
    """Tambah hitungan gagal secara aman (dikunci per baris, anti serangan paralel)."""
    with transaksi() as cur:
        cur.execute("SELECT failed_attempts FROM users WHERE id = %s FOR UPDATE", (user["id"],))
        gagal = cur.fetchone()["failed_attempts"] + 1
        if gagal >= MAKS_GAGAL:
            cur.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = %s WHERE id = %s",
                (sekarang() + LAMA_KUNCI, user["id"]),
            )
        else:
            cur.execute("UPDATE users SET failed_attempts = %s WHERE id = %s",
                        (gagal, user["id"]))

    ip, ua = info_klien()
    if gagal >= MAKS_GAGAL:
        catat_log(aksi, f"{alasan} ({gagal}/{MAKS_GAGAL})", user["id"], user["username"])
        catat_log("akun_dikunci", f"{MAKS_GAGAL}x gagal, dikunci {LAMA_KUNCI.seconds // 60} menit",
                  user["id"], user["username"])
        kirim_peringatan(
            "tinggi", f"Akun {user['username']} dikunci sementara",
            f"Akun {user['username']} gagal login {MAKS_GAGAL} kali berturut-turut "
            f"({alasan}) dan dikunci {LAMA_KUNCI.seconds // 60} menit. "
            f"Percobaan terakhir dari IP {ip} ({ringkas_perangkat(ua)}).",
            untuk_user_id=user["id"], ke_pemilik=True, ke_superadmin=True,
        )
    else:
        catat_log(aksi, f"{alasan} ({gagal}/{MAKS_GAGAL})", user["id"], user["username"])
        if gagal == 2:
            kirim_peringatan(
                "info", f"Ada percobaan login gagal ke akun {user['username']}",
                f"Akun Anda gagal login {gagal} kali ({alasan}) dari IP {ip} "
                f"({ringkas_perangkat(ua)}). Apakah ini Anda?",
                untuk_user_id=user["id"], ke_pemilik=True,
            )
    _pantau_ip(ip)
    return gagal >= MAKS_GAGAL


def _selesai_login(user, pakai_2fa):
    """Semua pemeriksaan lolos: reset hitungan gagal, buat sesi baru, catat log."""
    ip, ua = info_klien()
    with transaksi() as cur:
        cur.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s",
                    (user["id"],))
        cur.execute(
            "SELECT 1 FROM log_aktivitas WHERE user_id = %s AND aksi = 'login_berhasil' "
            "AND ip_address = %s AND user_agent = %s LIMIT 1",
            (user["id"], ip, ua),
        )
        perangkat_dikenal = cur.fetchone() is not None

    # Kartu lama dibuang dulu (anti session fixation), lalu kartu baru dibuat
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["sesi_versi"] = user["sesi_versi"]
    session["totp_aktif"] = bool(user["totp_aktif"])
    session["sidik"] = sidik_browser()
    session["login_pada"] = time.time()

    catat_log("login_berhasil", "dengan 2FA" if pakai_2fa else "tanpa 2FA",
              user["id"], user["username"])
    if not perangkat_dikenal:
        kirim_peringatan(
            "info", f"Login dari perangkat baru: {user['username']}",
            f"Akun {user['username']} baru saja login dari perangkat atau lokasi baru: "
            f"IP {ip}, {ringkas_perangkat(ua)}. Apakah ini Anda?",
            untuk_user_id=user["id"], ke_pemilik=True,
        )
    return redirect(url_for("laporan.dashboard"))


def _qr_svg(uri):
    gambar = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    gambar.save(buf)
    svg = buf.getvalue().decode("utf-8")
    return svg[svg.index("<svg"):]  # buang baris <?xml ...?>


def _cocokkan_totp(secret, kode):
    """Kembalikan nomor langkah waktu (30 detik) kalau kode cocok, None kalau tidak.
    Toleransi ±30 detik untuk selisih jam HP."""
    totp = pyotp.TOTP(secret)
    sekarang_detik = int(time.time())
    for geser in (-1, 0, 1):
        t = sekarang_detik + geser * 30
        if hmac.compare_digest(totp.at(t), kode):
            return t // 30
    return None


# ---------------------------------------------------------------------
# Halaman
# ---------------------------------------------------------------------
@bp.route("/login", methods=["GET", "POST"])
def login():
    """Pintu khusus user biasa."""
    return _proses_login("user")


@bp.route("/admin/login", methods=["GET", "POST"])
def login_admin():
    """Pintu khusus admin (tim IT)."""
    return _proses_login("admin")


@bp.route("/superadmin/login", methods=["GET", "POST"])
def login_superadmin():
    """Pintu khusus super admin."""
    return _proses_login("superadmin")


def _proses_login(pintu):
    """Logika login yang sama untuk ketiga pintu. Bedanya: setiap pintu hanya
    menerima akun dengan role yang sesuai."""
    if "user_id" in session:
        return redirect(url_for("laporan.dashboard"))

    ke_sini = url_for(PINTU_LOGIN[pintu]["endpoint"])
    form = LoginForm()
    if form.validate_on_submit():
        ip, _ = info_klien()
        username = form.username.data.strip()
        password = form.password.data

        # 0. IP ini sedang diblokir?
        if ip_diblokir(ip):
            catat_log("login_ditolak", f"IP diblokir sementara (pintu {pintu})", username=username)
            flash("Terlalu banyak percobaan gagal dari perangkat ini. Coba lagi dalam 15 menit.",
                  "danger")
            return redirect(ke_sini)

        # 1. Cari akun (parameterized query = anti SQL Injection)
        with transaksi() as cur:
            cur.execute("SELECT * FROM users WHERE username = %s", (username,))
            user = cur.fetchone()

        # 2. Username tidak terdaftar
        if user is None:
            check_password_hash(HASH_PALSU, password)  # samakan waktu respons
            catat_log("login_gagal", f"username tidak terdaftar (pintu {pintu})", username=username)
            _pantau_ip(ip)
            flash(PESAN_GAGAL, "danger")
            return redirect(ke_sini)

        # 3. Salah pintu: role akun tidak sesuai halaman login ini.
        #    Pesan tetap umum supaya penyerang tidak tahu akun itu ada / role-nya apa.
        if user["role"] != pintu:
            check_password_hash(HASH_PALSU, password)
            catat_log("login_gagal",
                      f"salah pintu: akun role {user['role']} mencoba lewat {request.path}",
                      user["id"], username)
            _pantau_ip(ip)
            flash(PESAN_GAGAL, "danger")
            return redirect(ke_sini)

        # 4. Akun sedang dikunci (pesan tetap umum; pemilik diberi tahu lewat email)
        if user["locked_until"] and user["locked_until"] > sekarang():
            check_password_hash(HASH_PALSU, password)
            catat_log("login_ditolak", "akun sedang terkunci", user["id"], username)
            _pantau_ip(ip)
            flash(PESAN_GAGAL, "danger")
            return redirect(ke_sini)

        # 5. Password salah
        if not check_password_hash(user["password_hash"], password):
            _catat_gagal(user, "password salah")
            flash(PESAN_GAGAL, "danger")
            return redirect(ke_sini)

        # 6. Akun dinonaktifkan super admin
        if not user["is_active"]:
            catat_log("login_ditolak", "akun nonaktif", user["id"], username)
            flash("Akun ini dinonaktifkan. Hubungi super admin.", "danger")
            return redirect(ke_sini)

        # 7. Akun ber-2FA -> lanjut ke halaman kode
        if user["totp_aktif"]:
            session.clear()
            session["2fa_user_id"] = user["id"]
            session["2fa_mulai"] = time.time()
            session["2fa_pintu"] = pintu
            catat_log("menunggu_2fa", "password benar, menunggu kode 2FA", user["id"], username)
            return redirect(url_for("auth.login_2fa"))

        # 8. Tanpa 2FA -> selesai
        return _selesai_login(user, pakai_2fa=False)

    return render_template("login.html", form=form, pintu=PINTU_LOGIN[pintu])


@bp.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    user_id = session.get("2fa_user_id")
    kembali = url_for(PINTU_LOGIN.get(session.get("2fa_pintu"), PINTU_LOGIN["user"])["endpoint"])
    if not user_id or time.time() - session.get("2fa_mulai", 0) > BATAS_WAKTU_2FA:
        session.clear()
        flash("Waktu verifikasi habis. Silakan login kembali.", "info")
        return redirect(kembali)

    form = KodeForm()
    if form.validate_on_submit():
        ip, _ = info_klien()
        if ip_diblokir(ip):
            session.clear()
            catat_log("login_ditolak", "IP diblokir sementara (tahap 2FA)", user_id)
            flash("Terlalu banyak percobaan gagal dari perangkat ini. Coba lagi dalam 15 menit.",
                  "danger")
            return redirect(kembali)

        with transaksi() as cur:
            cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
            user = cur.fetchone()

        if (user is None or not user["is_active"] or not user["totp_aktif"]
                or (user["locked_until"] and user["locked_until"] > sekarang())):
            session.clear()
            flash(PESAN_GAGAL, "danger")
            return redirect(kembali)

        langkah = _cocokkan_totp(dekripsi(user["totp_secret"]), form.kode.data)

        if langkah is not None and (user["totp_terakhir"] is None or langkah > user["totp_terakhir"]):
            with transaksi() as cur:
                cur.execute("UPDATE users SET totp_terakhir = %s WHERE id = %s", (langkah, user_id))
            user["totp_terakhir"] = langkah
            return _selesai_login(user, pakai_2fa=True)

        alasan = "kode 2FA sudah pernah dipakai (replay)" if langkah is not None else "kode 2FA salah"
        terkunci = _catat_gagal(user, alasan, aksi="2fa_gagal")
        if terkunci:
            session.clear()
            flash(PESAN_GAGAL, "danger")
            return redirect(kembali)
        flash("Kode verifikasi salah atau sudah kedaluwarsa.", "danger")
        return redirect(url_for("auth.login_2fa"))

    return render_template("login_2fa.html", form=form, kembali=kembali)


@bp.route("/logout", methods=["POST"])
def logout():
    # Hanya lewat POST + token CSRF, supaya tidak bisa dipicu dari link website lain
    kembali = url_login(session.get("role"))
    if "user_id" in session:
        uid = session["user_id"]
        # Naikkan versi sesi: cookie lama (termasuk yang dicuri) langsung tidak berlaku
        with transaksi() as cur:
            cur.execute("UPDATE users SET sesi_versi = sesi_versi + 1 WHERE id = %s", (uid,))
        catat_log("logout", "semua sesi akun ini diakhiri", uid, session["username"])
    session.clear()
    flash("Kamu sudah keluar.", "info")
    return redirect(kembali)


@bp.route("/akun/2fa", methods=["GET", "POST"])
@login_required
def atur_2fa():
    uid = session["user_id"]
    with transaksi() as cur:
        cur.execute("SELECT username, totp_secret, totp_aktif FROM users WHERE id = %s", (uid,))
        user = cur.fetchone()
        if user["totp_aktif"]:
            return render_template("atur_2fa.html", sudah_aktif=True)
        if not user["totp_secret"]:
            user["totp_secret"] = enkripsi(pyotp.random_base32())
            cur.execute("UPDATE users SET totp_secret = %s WHERE id = %s", (user["totp_secret"], uid))

    secret = dekripsi(user["totp_secret"])
    form = KodeForm()
    if form.validate_on_submit():
        langkah = _cocokkan_totp(secret, form.kode.data)
        if langkah is None:
            catat_log("2fa_setup_gagal", "kode salah saat aktivasi 2FA", uid, user["username"])
            flash("Kode tidak cocok. Pastikan jam di HP sudah otomatis, lalu coba lagi.", "danger")
            return redirect(url_for("auth.atur_2fa"))
        with transaksi() as cur:
            cur.execute("UPDATE users SET totp_aktif = TRUE, totp_terakhir = %s WHERE id = %s",
                        (langkah, uid))
        session["totp_aktif"] = True
        catat_log("2fa_diaktifkan", None, uid, user["username"])
        kirim_peringatan("info", f"2FA diaktifkan untuk {user['username']}",
                         f"Verifikasi dua langkah (2FA) berhasil diaktifkan untuk akun "
                         f"{user['username']}.", untuk_user_id=uid, ke_pemilik=True)
        flash("2FA berhasil diaktifkan. Mulai sekarang login membutuhkan kode dari aplikasi.", "info")
        return redirect(url_for("laporan.dashboard"))

    uri = pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name=NAMA_SISTEM)
    kunci_tampil = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("atur_2fa.html", sudah_aktif=False, form=form,
                           qr_svg=_qr_svg(uri), kunci=kunci_tampil)


@bp.route("/akun/password", methods=["GET", "POST"])
@login_required
def ganti_password():
    form = GantiPasswordForm()
    if form.validate_on_submit():
        uid = session["user_id"]
        with transaksi() as cur:
            cur.execute("SELECT username, password_hash FROM users WHERE id = %s", (uid,))
            user = cur.fetchone()

        if not check_password_hash(user["password_hash"], form.lama.data):
            catat_log("ganti_password_gagal", "password lama salah", uid, user["username"])
            flash("Password lama salah.", "danger")
            return redirect(url_for("auth.ganti_password"))

        kurang = cek_kekuatan_password(form.baru.data, user["username"])
        if kurang:
            flash("Password baru belum kuat: " + ", ".join(kurang) + ".", "danger")
            return redirect(url_for("auth.ganti_password"))
        if check_password_hash(user["password_hash"], form.baru.data):
            flash("Password baru tidak boleh sama dengan password lama.", "danger")
            return redirect(url_for("auth.ganti_password"))

        with transaksi() as cur:
            cur.execute(
                "UPDATE users SET password_hash = %s, password_diubah = %s, "
                "sesi_versi = sesi_versi + 1 WHERE id = %s",
                (generate_password_hash(form.baru.data), sekarang(), uid),
            )
            cur.execute("SELECT sesi_versi FROM users WHERE id = %s", (uid,))
            session["sesi_versi"] = cur.fetchone()["sesi_versi"]

        catat_log("ganti_password", "berhasil; sesi di perangkat lain dikeluarkan", uid, user["username"])
        kirim_peringatan("tinggi", f"Password akun {user['username']} diganti",
                         f"Password akun {user['username']} baru saja diganti. "
                         f"Semua sesi di perangkat lain otomatis dikeluarkan.",
                         untuk_user_id=uid, ke_pemilik=True)
        flash("Password berhasil diganti. Sesi di perangkat lain sudah dikeluarkan.", "info")
        return redirect(url_for("laporan.dashboard"))

    return render_template("ganti_password.html", form=form)
