"""Membuat akun lewat terminal (dipakai untuk super admin pertama)."""
import getpass
import re

from werkzeug.security import generate_password_hash

from db import get_db
from form import POLA_EMAIL, POLA_USERNAME
from keamanan import cek_kekuatan_password

ROLE_VALID = ("user", "admin", "superadmin")

username = input("Username: ").strip()
email = input("Email (untuk notifikasi keamanan): ").strip().lower()
role = input("Role (user/admin/superadmin): ").strip().lower()
password = getpass.getpass("Password (tidak tampil saat diketik): ")
ulang = getpass.getpass("Ulangi password: ")

kurang = cek_kekuatan_password(password, username)
if not re.match(POLA_USERNAME, username) or not 3 <= len(username) <= 50:
    print("Username hanya boleh huruf, angka, garis bawah (3-50 karakter). Dibatalkan.")
elif not re.match(POLA_EMAIL, email):
    print("Format email tidak valid. Dibatalkan.")
elif role not in ROLE_VALID:
    print("Role tidak valid. Dibatalkan.")
elif password != ulang:
    print("Password tidak sama. Dibatalkan.")
elif kurang:
    print("Password belum kuat, harus: " + ", ".join(kurang) + ". Dibatalkan.")
else:
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE username = %s", (username,))
            if cur.fetchone():
                print("Username sudah dipakai. Dibatalkan.")
            else:
                cur.execute(
                    "INSERT INTO users (username, email, password_hash, role) VALUES (%s, %s, %s, %s)",
                    (username, email, generate_password_hash(password), role),
                )
                conn.commit()
                print(f"Akun {username} ({role}) berhasil dibuat.")
    finally:
        conn.close()
