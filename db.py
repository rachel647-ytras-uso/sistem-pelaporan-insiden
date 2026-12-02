"""Koneksi database, transaksi, waktu sistem, dan pencatatan log (audit trail)."""
import os
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pymysql
from dotenv import load_dotenv
from flask import has_request_context, request

load_dotenv()

# Zona waktu sistem: WITA (UTC+08:00). Bisa diubah lewat .env (APP_TZ_OFFSET).
TZ_OFFSET = int(os.getenv("APP_TZ_OFFSET", "8"))
TZ = timezone(timedelta(hours=TZ_OFFSET))
TZ_LABEL = os.getenv("APP_TZ_LABEL", "WITA")


def sekarang():
    """Waktu sekarang dalam zona waktu sistem, presisi mikrodetik."""
    return datetime.now(TZ).replace(tzinfo=None)


def get_db():
    """Membuka koneksi ke database MySQL (akun app_insiden, hak terbatas)."""
    return pymysql.connect(
        host=os.getenv("DB_HOST"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME"),
        cursorclass=pymysql.cursors.DictCursor,
        charset="utf8mb4",
        autocommit=False,
    )


@contextmanager
def transaksi():
    """Semua perintah di dalam blok ini berhasil semua, atau dibatalkan semua (ACID).

    Contoh:
        with transaksi() as cur:
            cur.execute(...)
            cur.execute(...)
    Kalau terjadi error di tengah jalan -> ROLLBACK, data tidak setengah tersimpan.
    """
    conn = get_db()
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def info_klien():
    """Alamat IP dan browser/perangkat pengunjung."""
    if not has_request_context():
        return None, None
    ip = request.remote_addr
    ua = (request.user_agent.string or "")[:255]
    return ip, ua


def catat_log(aksi, detail=None, user_id=None, username=None):
    """Menulis satu baris ke buku tamu (tabel log_aktivitas).

    Memakai koneksi sendiri supaya log TETAP tersimpan walaupun
    transaksi utama gagal dan di-rollback.
    """
    ip, ua = info_klien()
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO log_aktivitas "
                "(user_id, username, aksi, detail, ip_address, user_agent, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (user_id, (username or "")[:50] or None, aksi,
                 (detail or "")[:255] or None, ip, ua, sekarang()),
            )
        conn.commit()
    finally:
        conn.close()
