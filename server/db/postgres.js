const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const { readConfig } = require('../config');
const { createSeedState } = require('./seedData');

let pool = null;
let poolConnStr = '';
let pgReady = false;
let lastProbeFailedAt = 0;
let pgVersionLabel = 'PostgreSQL (Docker)';

function getPool() {
  const cfg = readConfig();
  if (!cfg.HAS_PG_CREDENTIALS) {
    return null;
  }
  if (!pool || poolConnStr !== cfg.DATABASE_URL) {
    if (pool) {
      pool.end().catch(() => {});
    }
    poolConnStr = cfg.DATABASE_URL;
    pool = new Pool({
      connectionString: cfg.DATABASE_URL,
      max: 10,
      connectionTimeoutMillis: 2000,
      idleTimeoutMillis: 30000,
    });
    pool.on('error', () => {
      pgReady = false;
    });
  }
  return pool;
}

// DB-02: Helper eksekusi transaksi database atomik (BEGIN / COMMIT / ROLLBACK)
async function withPgTransaction(workFn) {
  const p = getPool();
  if (!p) {
    throw new Error('Koneksi pool PostgreSQL tidak tersedia.');
  }
  const client = await p.connect();
  try {
    await client.query('BEGIN');
    const result = await workFn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function ensurePostgresReady(forceProbe = false) {
  const cfg = readConfig();
  if (!cfg.HAS_PG_CREDENTIALS) {
    pgReady = false;
    return false;
  }
  if (pgReady && pool && poolConnStr === cfg.DATABASE_URL) return true;
  if (!forceProbe && Date.now() - lastProbeFailedAt < 4000) {
    return false;
  }

  try {
    const p = getPool();
    const verRes = await p.query("SELECT current_setting('server_version') AS ver");
    const ver = verRes.rows[0]?.ver || '16';
    pgVersionLabel = `PostgreSQL ${ver.split(' ')[0]} (Docker)`;

    const schemaSql = fs.readFileSync(
      path.join(__dirname, '..', '..', 'database', 'schema.sql'),
      'utf8'
    );
    await p.query(schemaSql);

    const countRes = await p.query('SELECT COUNT(*)::int AS cnt FROM users');
    if ((countRes.rows[0]?.cnt || 0) === 0) {
      await seedPostgresData();
    }

    pgReady = true;
    return true;
  } catch {
    pgReady = false;
    lastProbeFailedAt = Date.now();
    return false;
  }
}

async function seedPostgresData() {
  const seed = createSeedState();
  await withPgTransaction(async (client) => {
    await client.query(`
      TRUNCATE TABLE
        sessions,
        data_requests,
        access_logs,
        data_consent,
        access_requests,
        transactions,
        personal_info,
        users
      RESTART IDENTITY CASCADE
    `);

    for (const r of seed.roles) {
      await client.query(
        `INSERT INTO roles (role_id, role_name, description)
         VALUES ($1, $2, $3)
         ON CONFLICT (role_id) DO UPDATE SET role_name = EXCLUDED.role_name, description = EXCLUDED.description`,
        [r.role_id, r.role_name, r.description]
      );
    }

    for (const u of seed.users) {
      await client.query(
        `INSERT INTO users (
          user_id, account_code, username, email, masked_email,
          password_hash, role_id, role_label, public_key, account_status, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [
          u.user_id,
          u.account_code,
          u.username,
          u.email,
          u.masked_email,
          u.password_hash,
          u.role_id,
          u.role_label,
          u.public_key,
          u.account_status,
          u.created_at,
        ]
      );
    }

    for (const pi of seed.personal_info) {
      await client.query(
        `INSERT INTO personal_info (
          info_id, user_id, encrypted_payload, nonce, auth_tag,
          encrypted_session_key, key_version, is_bootstrap_synthetic, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          pi.info_id,
          pi.user_id,
          pi.encrypted_payload,
          pi.nonce,
          pi.auth_tag,
          pi.encrypted_session_key,
          pi.key_version,
          Boolean(pi.is_bootstrap_synthetic),
          pi.updated_at,
        ]
      );
    }

    for (const t of seed.transactions) {
      await client.query(
        `INSERT INTO transactions (
          trx_id, reference_code, user_id, account_code, category, amount,
          payment_method, transaction_date, display_date_short, display_date_full,
          status, muzakki_status, include_in_muzakki_initial, created_via_simulation, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
        [
          t.trx_id,
          t.reference_code,
          t.user_id,
          t.account_code,
          t.category,
          t.amount,
          t.payment_method,
          t.transaction_date,
          t.display_date_short,
          t.display_date_full,
          t.status,
          t.muzakki_status,
          Boolean(t.include_in_muzakki_initial),
          Boolean(t.created_via_simulation),
          t.created_at,
        ]
      );
    }

    for (const ar of seed.access_requests) {
      await client.query(
        `INSERT INTO access_requests (
          request_id, request_code, admin_id, admin_role_label, requester_short,
          user_id, account_code, requested_fields, purpose, status,
          relayed_ciphertext, relayed_nonce, relayed_auth_tag, relayed_wrapped_key, relayed_mode,
          requested_at, decided_at, expires_at, display_expires_short, display_expires_full
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
        [
          ar.request_id,
          ar.request_code,
          ar.admin_id,
          ar.admin_role_label,
          ar.requester_short,
          ar.user_id,
          ar.account_code,
          ar.requested_fields,
          ar.purpose,
          ar.status,
          ar.relayed_ciphertext,
          ar.relayed_nonce,
          ar.relayed_auth_tag,
          ar.relayed_wrapped_key,
          ar.relayed_mode,
          ar.requested_at,
          ar.decided_at,
          ar.expires_at,
          ar.display_expires_short,
          ar.display_expires_full,
        ]
      );
    }

    for (const dc of seed.data_consent) {
      await client.query(
        `INSERT INTO data_consent (
          consent_id, request_id, request_code, user_id, purpose,
          fields_scope, status, granted_at, revoked_at, expires_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (request_id) DO UPDATE SET
           status = EXCLUDED.status,
           granted_at = EXCLUDED.granted_at,
           revoked_at = EXCLUDED.revoked_at,
           expires_at = EXCLUDED.expires_at`,
        [
          dc.consent_id,
          dc.request_id,
          dc.request_code,
          dc.user_id,
          dc.purpose,
          dc.fields_scope,
          dc.status,
          dc.granted_at,
          dc.revoked_at,
          dc.expires_at,
        ]
      );
    }

    for (const al of seed.access_logs) {
      await client.query(
        `INSERT INTO access_logs (
          log_id, event_code, actor_id, actor_role, actor_role_label,
          target_user_id, request_id, object_ref, action, data_type,
          purpose, decision, result_code, timestamp, display_time, display_ref
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
        [
          al.log_id,
          al.event_code,
          al.actor_id,
          al.actor_role,
          al.actor_role_label,
          al.target_user_id,
          al.request_id,
          al.object_ref,
          al.action,
          al.data_type,
          al.purpose,
          al.decision,
          al.result_code,
          al.timestamp,
          al.display_time,
          al.display_ref,
        ]
      );
    }
  });
}

async function closePostgresPool() {
  if (pool) {
    await pool.end().catch(() => {});
    pool = null;
    poolConnStr = '';
    pgReady = false;
  }
}

function getPostgresStatus() {
  const cfg = readConfig();
  if (!cfg.HAS_PG_CREDENTIALS) {
    return {
      connected: false,
      engine_label: 'In-Memory Fallback (Kredensial PostgreSQL belum diatur di .env)',
    };
  }
  return {
    connected: pgReady,
    engine_label: pgReady ? pgVersionLabel : 'In-Memory Fallback (Menunggu Docker PostgreSQL)',
  };
}

module.exports = {
  getPool,
  withPgTransaction,
  ensurePostgresReady,
  seedPostgresData,
  closePostgresPool,
  getPostgresStatus,
};
