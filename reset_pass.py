"""Darurat: ganti password, buka kunci, dan/atau reset 2FA lewat terminal."""
import getpass

from werkzeug.security import generate_password_hash

from db import get_db, sekarang
from keamanan import cek_kekuatan_password

username = input("Username yang mau di-reset: ").strip()
ganti_pw = input("Ganti password? (y/n): ").strip().lower() == "y"
reset_2fa = input("Reset 2FA (misalnya HP hilang)? (y/n): ").strip().lower() == "y"

password = None
if ganti_pw:
    password = getpass.getpass("Password baru (tidak tampil saat diketik): ")
    ulang = getpass.getpass("Ulangi password baru: ")
    kurang = cek_kekuatan_password(password, username)
    if password != ulang:
        raise SystemExit("Password tidak sama. Dibatalkan.")
    if kurang:
        raise SystemExit("Password belum kuat, harus: " + ", ".join(kurang) + ". Dibatalkan.")

conn = get_db()
try:
    with conn.cursor() as cur:
        jumlah = cur.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL, sesi_versi = sesi_versi + 1 "
            "WHERE username = %s",
            (username,),
        )
        if jumlah and password:
            cur.execute(
                "UPDATE users SET password_hash = %s, password_diubah = %s WHERE username = %s",
                (generate_password_hash(password), sekarang(), username),
            )
        if jumlah and reset_2fa:
            cur.execute(
                "UPDATE users SET totp_secret = NULL, totp_aktif = FALSE, totp_terakhir = NULL "
                "WHERE username = %s",
                (username,),
            )
    conn.commit()
    print("Selesai: akun dibuka kuncinya." if jumlah else "Username tidak ditemukan.")
    if jumlah and password:
        print("Password sudah diganti.")
    if jumlah and reset_2fa:
        print("2FA sudah di-reset. Aktifkan ulang saat login berikutnya.")
finally:
    conn.close()
