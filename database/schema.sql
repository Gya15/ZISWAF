-- ============================================================================
-- RANCANGAN BASIS DATA POSTGRESQL (ERD & KAMUS DATA BAB 8)
-- Sistem Informasi Manajemen ZISWAF Berbasis Privacy-First & Digital Amanah
-- Prinsip: Data Minimization, Purpose Limitation, Identity-Transaction Separation
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Tabel roles: Daftar peran dan batas kewenangan (RBAC)
CREATE TABLE IF NOT EXISTS roles (
    role_id VARCHAR(32) PRIMARY KEY,
    role_name VARCHAR(64) NOT NULL UNIQUE,
    description TEXT NOT NULL
);

-- 2. Tabel users: Data akun & autentikasi (tanpa NIK/alamat plaintext, tanpa private key)
CREATE TABLE IF NOT EXISTS users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_code VARCHAR(24) NOT NULL UNIQUE,
    username VARCHAR(64) NOT NULL,
    email VARCHAR(160) NOT NULL UNIQUE,
    masked_email VARCHAR(160) NOT NULL,
    password_hash TEXT NOT NULL,
    role_id VARCHAR(32) NOT NULL REFERENCES roles(role_id),
    role_label VARCHAR(64) NOT NULL,
    public_key TEXT,
    account_status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Tabel personal_info: Atribut identitas sensitif dalam bentuk ciphertext (Zero-Knowledge)
-- Catatan: Private key tidak pernah dikirim atau disimpan di server (NFR-02).
CREATE TABLE IF NOT EXISTS personal_info (
    info_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL UNIQUE REFERENCES users(user_id) ON DELETE CASCADE,
    encrypted_payload TEXT NOT NULL,
    nonce TEXT NOT NULL,
    auth_tag TEXT NOT NULL,
    encrypted_session_key TEXT NOT NULL,
    key_version VARCHAR(48) NOT NULL DEFAULT 'v1-aes256gcm-rsaoaep2048',
    is_bootstrap_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Tabel transactions: Catatan transaksi ZISWAF terpisah dari identitas pribadi (FR-06..FR-10)
-- Catatan: Menggunakan user_id & account_code pseudonim; tidak menyimpan nama, NIK, telepon, alamat.
CREATE TABLE IF NOT EXISTS transactions (
    trx_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reference_code VARCHAR(24) NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(user_id),
    account_code VARCHAR(24) NOT NULL,
    category VARCHAR(24) NOT NULL CHECK (category IN ('Zakat', 'Infak', 'Sedekah', 'Wakaf')),
    amount NUMERIC(15, 0) NOT NULL CHECK (amount > 0),
    payment_method VARCHAR(64) NOT NULL DEFAULT 'Transfer bank',
    transaction_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    display_date_short VARCHAR(40) NOT NULL,
    display_date_full VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL CHECK (status IN ('Berhasil', 'Tercatat', 'Perlu ditinjau', 'Gagal')),
    muzakki_status VARCHAR(32) NOT NULL DEFAULT 'Berhasil',
    include_in_muzakki_initial BOOLEAN NOT NULL DEFAULT TRUE,
    created_via_simulation BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Tabel access_requests: Permintaan akses atribut spesifik oleh Admin Verifikasi (FR-13..FR-16)
CREATE TABLE IF NOT EXISTS access_requests (
    request_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_code VARCHAR(24) NOT NULL UNIQUE,
    admin_id UUID NOT NULL REFERENCES users(user_id),
    admin_role_label VARCHAR(64) NOT NULL DEFAULT 'Admin Verifikasi',
    requester_short VARCHAR(32) NOT NULL DEFAULT 'Verifikasi',
    user_id UUID NOT NULL REFERENCES users(user_id),
    account_code VARCHAR(24) NOT NULL,
    requested_fields TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status VARCHAR(24) NOT NULL CHECK (status IN ('Menunggu', 'Disetujui', 'Ditolak', 'Dicabut', 'Kedaluwarsa')),
    relayed_ciphertext TEXT,
    relayed_nonce TEXT,
    relayed_auth_tag TEXT,
    relayed_wrapped_key TEXT,
    relayed_mode VARCHAR(64),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    display_expires_short VARCHAR(64) NOT NULL,
    display_expires_full VARCHAR(64) NOT NULL
);

-- 6. Tabel data_consent: Bukti persetujuan eksplisit (DB-01: UNIQUE pada request_id, relasi 1:1)
CREATE TABLE IF NOT EXISTS data_consent (
    consent_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id UUID NOT NULL UNIQUE REFERENCES access_requests(request_id) ON DELETE CASCADE,
    request_code VARCHAR(24) NOT NULL,
    user_id UUID NOT NULL REFERENCES users(user_id),
    purpose TEXT NOT NULL,
    fields_scope TEXT NOT NULL,
    status VARCHAR(24) NOT NULL CHECK (status IN ('Menunggu', 'Disetujui', 'Ditolak', 'Dicabut', 'Kedaluwarsa')),
    granted_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL
);

-- Migrasi idempoten DB-01 untuk volume database lama yang belum memiliki UNIQUE(request_id)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY(c.conkey)
        WHERE t.relname = 'data_consent'
          AND c.contype = 'u'
          AND a.attname = 'request_id'
    ) THEN
        DELETE FROM data_consent dc
        USING data_consent dup
        WHERE dc.request_id = dup.request_id
          AND dc.ctid < dup.ctid;

        ALTER TABLE data_consent
        ADD CONSTRAINT uq_data_consent_request_id UNIQUE (request_id);
    END IF;
END $$;

-- 7. Tabel access_logs: Audit metadata anti-tajassus tanpa nilai plaintext identitas (FR-17, FR-18, NFR-06)
CREATE TABLE IF NOT EXISTS access_logs (
    log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_code VARCHAR(24) NOT NULL UNIQUE,
    actor_id UUID REFERENCES users(user_id),
    actor_role VARCHAR(32) NOT NULL,
    actor_role_label VARCHAR(32) NOT NULL,
    target_user_id UUID REFERENCES users(user_id),
    request_id UUID REFERENCES access_requests(request_id),
    object_ref VARCHAR(32) NOT NULL,
    action VARCHAR(96) NOT NULL,
    data_type VARCHAR(64) NOT NULL,
    purpose TEXT NOT NULL DEFAULT '-',
    decision VARCHAR(32) NOT NULL,
    result_code VARCHAR(32) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    display_time VARCHAR(64) NOT NULL,
    display_ref VARCHAR(96) NOT NULL
);

-- 8. Tabel data_requests: Permintaan ekspor & penghapusan data beserta catatan retensi backup (FR-20..FR-22)
CREATE TABLE IF NOT EXISTS data_requests (
    data_request_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_ref VARCHAR(24) NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(user_id),
    request_type VARCHAR(24) NOT NULL CHECK (request_type IN ('EXPORT', 'DELETE')),
    status VARCHAR(64) NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    processed_at TIMESTAMPTZ,
    retention_note TEXT
);

-- 9. Tabel sessions: Manajemen sesi autentikasi berbasis token
CREATE TABLE IF NOT EXISTS sessions (
    token VARCHAR(128) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role_id VARCHAR(32) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_transactions_user_id ON transactions(user_id);
CREATE INDEX IF NOT EXISTS idx_transactions_category_status ON transactions(category, status);
CREATE INDEX IF NOT EXISTS idx_access_requests_user_status ON access_requests(user_id, status);
CREATE INDEX IF NOT EXISTS idx_access_logs_timestamp ON access_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

INSERT INTO roles (role_id, role_name, description) VALUES
    ('MUZAKKI', 'Muzakki', 'Pemilik data pribadi, kontributor ZISWAF, dan pemegang hak kedaulatan data.'),
    ('ADMIN_KEUANGAN', 'Admin Keuangan', 'Pengelola pencatatan transaksi dan laporan agregat tanpa akses identitas pribadi.'),
    ('ADMIN_VERIFIKASI', 'Admin Verifikasi', 'Petugas validasi berbasis izin eksplisit per atribut dan masa berlaku.'),
    ('AUDITOR_SYARIAH', 'Auditor Syariah', 'Pengawas kepatuhan prosedur privasi dan log aktivitas berbasis metadata (hanya baca).')
ON CONFLICT (role_id) DO NOTHING;
