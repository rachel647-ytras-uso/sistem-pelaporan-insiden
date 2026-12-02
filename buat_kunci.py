"""Membuat SECRET_KEY dan ENCRYPTION_KEY baru untuk file .env."""
import secrets
from cryptography.fernet import Fernet

print("Salin dua baris ini ke file .env:\n")
print(f"SECRET_KEY='{secrets.token_hex(32)}'")
print(f"ENCRYPTION_KEY='{Fernet.generate_key().decode()}'")
print("\nPENTING: simpan ENCRYPTION_KEY baik-baik. Kalau hilang, isi laporan terenkripsi tidak bisa dibaca lagi.")
