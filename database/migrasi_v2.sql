-- =====================================================================
-- MIGRASI VERSI 2 — jalankan SEKALI SAJA di MySQL Workbench (akun root)
-- Untuk database sistem_insiden yang sudah ada. Data lama tidak hilang.
-- =====================================================================
USE sistem_insiden;

-- 1. Tabel users: email, 2FA, versi sesi
ALTER TABLE users
  ADD COLUMN email           VARCHAR(120) NULL AFTER username,
  ADD COLUMN totp_secret     VARCHAR(255) NULL,
  ADD COLUMN totp_aktif      BOOLEAN      NOT NULL DEFAULT FALSE,
  ADD COLUMN totp_terakhir   BIGINT       NULL,
  ADD COLUMN sesi_versi      INT          NOT NULL DEFAULT 0,
  ADD COLUMN password_diubah DATETIME     NULL;

-- 2. Tabel log_aktivitas: waktu milidetik, info browser, index untuk deteksi cepat
ALTER TABLE log_aktivitas
  MODIFY COLUMN created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  ADD COLUMN user_agent VARCHAR(255) NULL AFTER ip_address,
  ADD INDEX idx_log_ip_waktu   (ip_address, created_at),
  ADD INDEX idx_log_aksi_waktu (aksi, created_at),
  ADD INDEX idx_log_user_waktu (user_id, created_at);

-- 3. Tabel baru: peringatan keamanan (alert) + status email
CREATE TABLE peringatan (
  id             INT AUTO_INCREMENT PRIMARY KEY,
  tingkat        ENUM('info','tinggi','kritis') NOT NULL,
  judul          VARCHAR(150) NOT NULL,
  pesan          VARCHAR(600) NOT NULL,
  untuk_user_id  INT          NULL,
  email_tujuan   VARCHAR(600) NULL,
  status_email   ENUM('antri','terkirim','gagal','simulasi','tanpa_email') NOT NULL,
  dibaca         BOOLEAN      NOT NULL DEFAULT FALSE,
  created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  INDEX idx_peringatan_waktu (created_at),
  FOREIGN KEY (untuk_user_id) REFERENCES users(id)
);

-- Akun app_insiden otomatis punya akses ke tabel baru karena
-- GRANT sebelumnya berlaku untuk sistem_insiden.* (semua tabel).
