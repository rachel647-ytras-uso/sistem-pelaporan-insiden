"""Jalankan SEKALI setelah migrasi_v2.sql: mengenkripsi isi laporan lama di database."""
from db import get_db
from keamanan import enkripsi

conn = get_db()
jumlah = 0
try:
    with conn.cursor() as cur:
        cur.execute("SELECT id, deskripsi, catatan_admin FROM laporan")
        for r in cur.fetchall():
            ubah = {}
            # Token Fernet selalu diawali 'gAAAAA' -> yang belum, berarti masih teks biasa
            if r["deskripsi"] and not r["deskripsi"].startswith("gAAAAA"):
                ubah["deskripsi"] = enkripsi(r["deskripsi"])
            if r["catatan_admin"] and not r["catatan_admin"].startswith("gAAAAA"):
                ubah["catatan_admin"] = enkripsi(r["catatan_admin"])
            if ubah:
                cur.execute(
                    "UPDATE laporan SET deskripsi = %s, catatan_admin = %s WHERE id = %s",
                    (ubah.get("deskripsi", r["deskripsi"]),
                     ubah.get("catatan_admin", r["catatan_admin"]), r["id"]),
                )
                jumlah += 1
    conn.commit()
    print(f"Selesai. {jumlah} laporan dienkripsi.")
except Exception:
    conn.rollback()
    print("Gagal, semua perubahan dibatalkan (rollback).")
    raise
finally:
    conn.close()
