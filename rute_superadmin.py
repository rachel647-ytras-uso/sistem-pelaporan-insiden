"""Ruangan super admin: kelola akun, log aktivitas, peringatan keamanan."""
from flask import Blueprint, render_template, redirect, url_for, flash, session, abort, request
from werkzeug.security import generate_password_hash

from auth import role_required
from db import transaksi, catat_log, sekarang
from form import AkunBaruForm, UbahAkunForm, AksiForm
from keamanan import cek_kekuatan_password, kirim_peringatan

bp = Blueprint("superadmin", __name__, url_prefix="/superadmin")


@bp.route("/akun", methods=["GET", "POST"])
@role_required("superadmin")
def kelola_akun():
    form_baru = AkunBaruForm()
    if form_baru.validate_on_submit():
        username = form_baru.username.data.strip()
        kurang = cek_kekuatan_password(form_baru.password.data, username)
        if kurang:
            flash("Password belum kuat: " + ", ".join(kurang) + ".", "danger")
            return redirect(url_for("superadmin.kelola_akun"))
        with transaksi() as cur:
            cur.execute("SELECT id FROM users WHERE username = %s", (username,))
            if cur.fetchone():
                flash("Username sudah dipakai.", "danger")
                return redirect(url_for("superadmin.kelola_akun"))
            cur.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (%s, %s, %s, %s)",
                (username, form_baru.email.data.strip().lower(),
                 generate_password_hash(form_baru.password.data), form_baru.role.data),
            )
        catat_log("buat_akun", f"{username} sebagai {form_baru.role.data}",
                  session["user_id"], session["username"])
        flash(f"Akun {username} berhasil dibuat.", "info")
        return redirect(url_for("superadmin.kelola_akun"))

    with transaksi() as cur:
        cur.execute(
            "SELECT id, username, email, role, is_active, locked_until, totp_aktif, created_at "
            "FROM users ORDER BY id"
        )
        daftar = cur.fetchall()

    form_ubah = {
        u["id"]: UbahAkunForm(
            prefix=f"u{u['id']}",
            data={"email": u["email"] or "", "role": u["role"],
                  "is_active": "1" if u["is_active"] else "0"},
        )
        for u in daftar
    }
    form_aksi = {u["id"]: AksiForm(prefix=f"r{u['id']}") for u in daftar}
    catat_log("lihat_akun", f"{len(daftar)} akun", session["user_id"], session["username"])
    return render_template("akun.html", form_baru=form_baru, daftar=daftar,
                           form_ubah=form_ubah, form_aksi=form_aksi, sekarang=sekarang())


@bp.route("/akun/<int:user_id>", methods=["POST"])
@role_required("superadmin")
def ubah_akun(user_id):
    form = UbahAkunForm(prefix=f"u{user_id}")
    if not form.validate_on_submit():
        flash("Data tidak valid. Periksa format email.", "danger")
        return redirect(url_for("superadmin.kelola_akun"))
    if user_id == session["user_id"]:
        flash("Kamu tidak bisa mengubah role atau status akunmu sendiri.", "danger")
        return redirect(url_for("superadmin.kelola_akun"))

    aktif = form.is_active.data == "1"
    email = (form.email.data or "").strip().lower() or None
    with transaksi() as cur:
        cur.execute("SELECT username, email, role, is_active FROM users WHERE id = %s FOR UPDATE",
                    (user_id,))
        target = cur.fetchone()
        if target is None:
            abort(404)
        berubah_akses = target["role"] != form.role.data or bool(target["is_active"]) != aktif
        cur.execute(
            "UPDATE users SET email = %s, role = %s, is_active = %s, failed_attempts = 0, "
            "locked_until = NULL, sesi_versi = sesi_versi + %s WHERE id = %s",
            (email, form.role.data, aktif, 1 if berubah_akses else 0, user_id),
        )

    ringkas = (f"{target['username']}: role {target['role']} -> {form.role.data}, "
               f"{'aktif' if aktif else 'nonaktif'}")
    catat_log("ubah_akun", ringkas, session["user_id"], session["username"])
    if berubah_akses:
        kirim_peringatan(
            "tinggi", f"Hak akses {target['username']} diubah",
            f"Super admin {session['username']} mengubah akun {ringkas}. "
            f"Sesi aktif akun tersebut otomatis dikeluarkan.",
            untuk_user_id=user_id, ke_pemilik=True, ke_superadmin=True,
        )
    flash(f"Akun {target['username']} diperbarui.", "info")
    return redirect(url_for("superadmin.kelola_akun"))


@bp.route("/akun/<int:user_id>/reset-2fa", methods=["POST"])
@role_required("superadmin")
def reset_2fa(user_id):
    form = AksiForm(prefix=f"r{user_id}")
    if not form.validate_on_submit():
        abort(400)
    if user_id == session["user_id"]:
        flash("2FA milikmu sendiri hanya bisa di-reset lewat script reset_pass.py.", "danger")
        return redirect(url_for("superadmin.kelola_akun"))
    with transaksi() as cur:
        cur.execute("SELECT username FROM users WHERE id = %s", (user_id,))
        target = cur.fetchone()
        if target is None:
            abort(404)
        cur.execute(
            "UPDATE users SET totp_secret = NULL, totp_aktif = FALSE, totp_terakhir = NULL, "
            "sesi_versi = sesi_versi + 1 WHERE id = %s",
            (user_id,),
        )
    catat_log("reset_2fa", f"2FA akun {target['username']} di-reset",
              session["user_id"], session["username"])
    kirim_peringatan(
        "tinggi", f"2FA akun {target['username']} di-reset",
        f"Super admin {session['username']} me-reset 2FA akun {target['username']}. "
        f"Pemilik akun harus mengaktifkan ulang 2FA saat login berikutnya.",
        untuk_user_id=user_id, ke_pemilik=True, ke_superadmin=True,
    )
    flash(f"2FA akun {target['username']} sudah di-reset.", "info")
    return redirect(url_for("superadmin.kelola_akun"))


@bp.route("/log")
@role_required("superadmin")
def lihat_log():
    aksi = request.args.get("aksi", "")[:50]
    username = request.args.get("username", "")[:50]
    syarat, nilai = [], []
    if aksi:
        syarat.append("aksi = %s")
        nilai.append(aksi)
    if username:
        syarat.append("username = %s")
        nilai.append(username)
    where = ("WHERE " + " AND ".join(syarat)) if syarat else ""

    with transaksi() as cur:
        cur.execute(f"SELECT * FROM log_aktivitas {where} ORDER BY id DESC LIMIT 300", nilai)
        logs = cur.fetchall()
        cur.execute("SELECT DISTINCT aksi FROM log_aktivitas ORDER BY aksi")
        daftar_aksi = [r["aksi"] for r in cur.fetchall()]
        cur.execute("SELECT DISTINCT username FROM log_aktivitas "
                    "WHERE username IS NOT NULL ORDER BY username LIMIT 200")
        daftar_user = [r["username"] for r in cur.fetchall()]

    catat_log("lihat_log", f"filter aksi={aksi or '-'} user={username or '-'}",
              session["user_id"], session["username"])
    return render_template("log.html", logs=logs, daftar_aksi=daftar_aksi,
                           daftar_user=daftar_user, aksi=aksi, username=username)


@bp.route("/peringatan", methods=["GET", "POST"])
@role_required("superadmin")
def peringatan():
    form = AksiForm()
    if form.validate_on_submit():
        with transaksi() as cur:
            cur.execute("UPDATE peringatan SET dibaca = TRUE WHERE dibaca = FALSE")
        catat_log("tandai_peringatan", "semua peringatan ditandai dibaca",
                  session["user_id"], session["username"])
        return redirect(url_for("superadmin.peringatan"))

    with transaksi() as cur:
        cur.execute(
            "SELECT p.*, u.username AS untuk FROM peringatan p "
            "LEFT JOIN users u ON p.untuk_user_id = u.id ORDER BY p.id DESC LIMIT 200"
        )
        daftar = cur.fetchall()
    catat_log("lihat_peringatan", f"{len(daftar)} peringatan", session["user_id"], session["username"])
    return render_template("peringatan.html", daftar=daftar, form=form)
