"""Halaman dashboard dan laporan insiden (user & admin)."""
from datetime import timedelta

from flask import Blueprint, render_template, redirect, url_for, flash, session, abort

from auth import login_required, role_required
from db import transaksi, catat_log, sekarang
from form import LaporanForm, TanganiForm
from keamanan import enkripsi, dekripsi

bp = Blueprint("laporan", __name__)


@bp.route("/dashboard")
@login_required
def dashboard():
    role = session["role"]
    data = {}
    with transaksi() as cur:
        if role == "user":
            cur.execute(
                "SELECT status, COUNT(*) AS n FROM laporan WHERE user_id = %s GROUP BY status",
                (session["user_id"],),
            )
            data["status"] = {r["status"]: r["n"] for r in cur.fetchall()}
            cur.execute(
                "SELECT id, judul, tingkat, status, created_at FROM laporan "
                "WHERE user_id = %s ORDER BY created_at DESC LIMIT 5",
                (session["user_id"],),
            )
            data["terbaru"] = cur.fetchall()
        else:
            cur.execute("SELECT status, COUNT(*) AS n FROM laporan GROUP BY status")
            data["status"] = {r["status"]: r["n"] for r in cur.fetchall()}
            cur.execute(
                "SELECT COUNT(*) AS n FROM laporan WHERE tingkat = 'kritis' AND status <> 'selesai'"
            )
            data["kritis_terbuka"] = cur.fetchone()["n"]
            cur.execute("SELECT kategori, COUNT(*) AS n FROM laporan GROUP BY kategori")
            data["kategori"] = {r["kategori"]: r["n"] for r in cur.fetchall()}
            cur.execute(
                "SELECT l.id, l.judul, l.tingkat, l.status, l.created_at, u.username AS pelapor "
                "FROM laporan l JOIN users u ON l.user_id = u.id "
                "WHERE l.status <> 'selesai' "
                "ORDER BY FIELD(l.tingkat, 'kritis', 'tinggi', 'sedang', 'rendah'), l.created_at "
                "LIMIT 5"
            )
            data["terbaru"] = cur.fetchall()

        if role == "superadmin":
            batas = sekarang()
            cur.execute(
                "SELECT COUNT(*) AS n FROM log_aktivitas "
                "WHERE aksi IN ('login_gagal', '2fa_gagal') AND created_at >= %s",
                (batas - timedelta(hours=24),),
            )
            data["gagal_24j"] = cur.fetchone()["n"]
            cur.execute(
                "SELECT COUNT(*) AS n FROM users WHERE locked_until IS NOT NULL AND locked_until > %s",
                (sekarang(),),
            )
            data["akun_terkunci"] = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) AS n, SUM(totp_aktif) AS dua FROM users WHERE is_active = TRUE")
            r = cur.fetchone()
            data["akun_aktif"] = r["n"]
            data["akun_2fa"] = int(r["dua"] or 0)
            cur.execute(
                "SELECT aksi, username, ip_address, created_at FROM log_aktivitas "
                "WHERE aksi IN ('login_gagal', '2fa_gagal', 'akun_dikunci', 'akses_ditolak', "
                "'login_ditolak', 'sesi_ditolak') ORDER BY id DESC LIMIT 6"
            )
            data["ancaman"] = cur.fetchall()

    return render_template("dashboard.html", d=data)


# ----- Ruangan USER -----
@bp.route("/laporan/baru", methods=["GET", "POST"])
@role_required("user")
def laporan_baru():
    form = LaporanForm()
    if form.validate_on_submit():
        with transaksi() as cur:
            cur.execute(
                "INSERT INTO laporan (user_id, judul, deskripsi, kategori, tingkat) "
                "VALUES (%s, %s, %s, %s, %s)",
                (session["user_id"], form.judul.data.strip(),
                 enkripsi(form.deskripsi.data.strip()),
                 form.kategori.data, form.tingkat.data),
            )
            laporan_id = cur.lastrowid
        catat_log("buat_laporan", f"laporan #{laporan_id} ({form.tingkat.data})",
                  session["user_id"], session["username"])
        flash("Laporan berhasil dikirim dan akan segera ditangani.", "info")
        return redirect(url_for("laporan.laporan_saya"))
    return render_template("laporan_form.html", form=form)


@bp.route("/laporan/saya")
@role_required("user")
def laporan_saya():
    with transaksi() as cur:
        cur.execute(
            "SELECT id, judul, kategori, tingkat, status, created_at FROM laporan "
            "WHERE user_id = %s ORDER BY created_at DESC",
            (session["user_id"],),
        )
        daftar = cur.fetchall()
    return render_template("laporan_list.html", judul="Laporan saya", daftar=daftar,
                           tampil_pelapor=False)


# ----- Ruangan ADMIN (super admin juga boleh) -----
@bp.route("/admin/laporan")
@role_required("admin", "superadmin")
def semua_laporan():
    with transaksi() as cur:
        cur.execute(
            "SELECT l.id, l.judul, l.kategori, l.tingkat, l.status, l.created_at, "
            "u.username AS pelapor FROM laporan l JOIN users u ON l.user_id = u.id "
            "ORDER BY (l.status = 'selesai'), "
            "FIELD(l.tingkat, 'kritis', 'tinggi', 'sedang', 'rendah'), l.created_at DESC"
        )
        daftar = cur.fetchall()
    catat_log("lihat_semua_laporan", f"{len(daftar)} laporan", session["user_id"], session["username"])
    return render_template("laporan_list.html", judul="Semua laporan", daftar=daftar,
                           tampil_pelapor=True)


# ----- Detail laporan (semua role, tapi dijaga) -----
@bp.route("/laporan/<int:laporan_id>", methods=["GET", "POST"])
@login_required
def laporan_detail(laporan_id):
    with transaksi() as cur:
        cur.execute(
            "SELECT l.*, p.username AS pelapor, a.username AS penangan "
            "FROM laporan l JOIN users p ON l.user_id = p.id "
            "LEFT JOIN users a ON l.ditangani_oleh = a.id WHERE l.id = %s",
            (laporan_id,),
        )
        laporan = cur.fetchone()

    if laporan is None:
        abort(404)

    # Anti IDOR: user hanya boleh membuka laporannya sendiri
    if session["role"] == "user" and laporan["user_id"] != session["user_id"]:
        catat_log("akses_ditolak", f"mencoba membuka laporan #{laporan_id} milik orang lain",
                  session["user_id"], session["username"])
        abort(403)

    laporan["deskripsi"] = dekripsi(laporan["deskripsi"])
    laporan["catatan_admin"] = dekripsi(laporan["catatan_admin"])

    form = None
    if session["role"] in ("admin", "superadmin"):
        form = TanganiForm(data={
            "status": laporan["status"],
            "catatan_admin": laporan["catatan_admin"] or "",
        })
        if form.validate_on_submit():
            catatan = form.catatan_admin.data.strip() or None
            with transaksi() as cur:
                cur.execute(
                    "UPDATE laporan SET status = %s, catatan_admin = %s, ditangani_oleh = %s "
                    "WHERE id = %s",
                    (form.status.data, enkripsi(catatan), session["user_id"], laporan_id),
                )
            catat_log("ubah_laporan",
                      f"laporan #{laporan_id}: {laporan['status']} -> {form.status.data}",
                      session["user_id"], session["username"])
            flash("Laporan berhasil diperbarui.", "info")
            return redirect(url_for("laporan.laporan_detail", laporan_id=laporan_id))

    catat_log("lihat_laporan", f"laporan #{laporan_id}", session["user_id"], session["username"])
    return render_template("laporan_detail.html", laporan=laporan, form=form)
