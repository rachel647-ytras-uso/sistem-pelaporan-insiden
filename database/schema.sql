-- =====================================================================
-- STRUKTUR DATABASE LENGKAP (versi 2) — untuk instalasi baru
-- Kalau database lama sudah ada, pakai migrasi_v2.sql saja.
-- =====================================================================
CREATE DATABASE IF NOT EXISTS sistem_insiden
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE sistem_insiden;

-- 1. Akun pengguna
CREATE TABLE users (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  username        VARCHAR(50)  NOT NULL UNIQUE,
  email           VARCHAR(120) NULL,
  password_hash   VARCHAR(255) NOT NULL,
  role            ENUM('user','admin','superadmin') NOT NULL DEFAULT 'user',
  is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
  failed_attempts INT          NOT NULL DEFAULT 0,
  locked_until    DATETIME     NULL,
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  totp_secret     VARCHAR(255) NULL,            -- terenkripsi (Fernet)
  totp_aktif      BOOLEAN      NOT NULL DEFAULT FALSE,
  totp_terakhir   BIGINT       NULL,            -- anti pemakaian ulang kode 2FA
  sesi_versi      INT          NOT NULL DEFAULT 0,
  password_diubah DATETIME     NULL
);

-- 2. Laporan insiden (deskripsi & catatan disimpan terenkripsi)
CREATE TABLE laporan (
  id             INT AUTO_INCREMENT PRIMARY KEY,
  user_id        INT          NOT NULL,
  judul          VARCHAR(150) NOT NULL,
  deskripsi      TEXT         NOT NULL,
  kategori       ENUM('phishing','malware','akses_ilegal','kebocoran_data','lainnya') NOT NULL,
  tingkat        ENUM('rendah','sedang','tinggi','kritis') NOT NULL,
  status         ENUM('baru','diproses','selesai') NOT NULL DEFAULT 'baru',
  catatan_admin  TEXT         NULL,
  ditangani_oleh INT          NULL,
  created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id)        REFERENCES users(id),
  FOREIGN KEY (ditangani_oleh) REFERENCES users(id)
);

-- 3. Log aktivitas (audit trail)
CREATE TABLE log_aktivitas (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id    INT          NULL,
  username   VARCHAR(50)  NULL,
  aksi       VARCHAR(50)  NOT NULL,
  detail     VARCHAR(255) NULL,
  ip_address VARCHAR(45)  NULL,
  user_agent VARCHAR(255) NULL,
  created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX idx_log_ip_waktu   (ip_address, created_at),
  INDEX idx_log_aksi_waktu (aksi, created_at),
  INDEX idx_log_user_waktu (user_id, created_at)
);

-- 4. Peringatan keamanan (alert)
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

-- Akun khusus aplikasi (jalankan terpisah, JANGAN simpan password asli di file ini):
-- CREATE USER 'app_insiden'@'localhost' IDENTIFIED BY '********';
-- GRANT SELECT, INSERT, UPDATE ON sistem_insiden.* TO 'app_insiden'@'localhost';
