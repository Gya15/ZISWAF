const fs = require('fs');
const path = require('path');
const { Pool, Client } = require('pg');
const { readConfig } = require('../config');
const { createSeedState } = require('./seedData');

let pool = null;
let poolConnStr = '';
let pgReady = false;
let lastProbeFailedAt = 0;
let pgVersionLabel = 'PostgreSQL (Docker)';
let activeRoleSecurity = {
  db_user: null,
  rolsuper: false,
  rolbypassrls: false,
  rolcreatedb: false,
  rolcreaterole: false,
  rolreplication: false,
  least_privilege_verified: false,
};

const APP_TABLES = [
  'roles',
  'users',
  'personal_info',
  'transactions',
  'access_requests',
  'data_consent',
  'access_logs',
  'data_requests',
  'sessions',
];

function quoteIdent(identifier) {
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(identifier)) {
    throw new Error(`Nama identifier PostgreSQL tidak valid: ${identifier}`);
  }
  return `"${identifier}"`;
}

function quoteLiteral(val) {
  return `'${String(val).replace(/'/g, "''")}'`;
}

function isLocalPostgresUrl(connUrl) {
  if (!connUrl) return true;
  try {
    const u = new URL(connUrl);
    const h = (u.hostname || '').toLowerCase();
    return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === 'postgres';
  } catch {
    return false;
  }
}

function buildPgConnectionOptions(connUrl, isPool = false) {
  const isLocal = isLocalPostgresUrl(connUrl);
  const opts = {
    connectionString: connUrl,
    connectionTimeoutMillis: isLocal ? (isPool ? 2000 : 4000) : 15000,
  };
  if (isPool) {
    opts.max = process.env.VERCEL === '1' ? 3 : 10;
    opts.idleTimeoutMillis = 30000;
  }
  if (!isLocal) {
    try {
      const u = new URL(connUrl);
      if (!u.searchParams.has('sslmode') && !u.searchParams.has('ssl')) {
        opts.ssl = true;
      }
    } catch {
      // Biarkan parser bawaan pg menangani URL
    }
  }
  return opts;
}

// Validasi tegas: tolak koneksi jika akun DB memiliki SUPERUSER atau BYPASSRLS
function assertLeastPrivilegeRole(roleRow) {
  if (!roleRow) {
    throw new Error('Tidak dapat memverifikasi atribut keamanan akun PostgreSQL pada pg_roles.');
  }
  if (roleRow.rolsuper === true || roleRow.rolbypassrls === true) {
    const flags = [
      roleRow.rolsuper ? 'SUPERUSER' : null,
      roleRow.rolbypassrls ? 'BYPASSRLS' : null,
    ]
      .filter(Boolean)
      .join(' & ');
    const err = new Error(
      `Pelanggaran Least-Privilege DB: Akun database '${roleRow.db_user}' masih memiliki hak ${flags}. Aplikasi wajib menggunakan role terbatas (NOSUPERUSER, NOBYPASSRLS).`
    );
    err.code = 'DB_PRIVILEGE_VIOLATION';
    throw err;
  }
  if (roleRow.rolcreatedb === true || roleRow.rolcreaterole === true) {
    const err = new Error(
      `Pelanggaran Least-Privilege DB: Akun database '${roleRow.db_user}' tidak boleh memiliki hak CREATEDB atau CREATEROLE.`
    );
    err.code = 'DB_PRIVILEGE_VIOLATION';
    throw err;
  }
}

// Migrasi skema & pembuatan/pencabutan hak berlebih pada APP_DB_USER menggunakan koneksi owner satu-kali
async function provisionLeastPrivilegeRoleAndSchema() {
  const cfg = readConfig();
  if (!cfg.HAS_ADMIN_PG_CREDENTIALS) {
    throw new Error(
      'ADMIN_DATABASE_URL atau POSTGRES_USER/POSTGRES_PASSWORD belum diatur untuk menjalankan migrasi skema & role.'
    );
  }
  if (!cfg.APP_DB_USER || !cfg.APP_DB_PASSWORD) {
    throw new Error('APP_DB_USER dan APP_DB_PASSWORD wajib diatur di .env untuk membuat role terbatas.');
  }
  if (cfg.RUNTIME_USES_SUPERUSER_CONFIG) {
    throw new Error('APP_DB_USER tidak boleh sama dengan akun superuser POSTGRES_USER.');
  }

  const adminClient = new Client(buildPgConnectionOptions(cfg.ADMIN_DATABASE_URL, false));

  await adminClient.connect();
  try {
    const schemaSql = fs.readFileSync(
      path.join(__dirname, '..', '..', 'database', 'schema.sql'),
      'utf8'
    );
    await adminClient.query(schemaSql);

    const appIdent = quoteIdent(cfg.APP_DB_USER);
    const appPassLit = quoteLiteral(cfg.APP_DB_PASSWORD);
    const dbRes = await adminClient.query('SELECT current_database() AS db_name');
    const dbIdent = quoteIdent(dbRes.rows[0].db_name);

    const roleExists = await adminClient.query(
      'SELECT 1 FROM pg_roles WHERE rolname = $1 LIMIT 1',
      [cfg.APP_DB_USER]
    );

    if (roleExists.rowCount === 0) {
      await adminClient.query(
        `CREATE ROLE ${appIdent} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD ${appPassLit}`
      );
    } else {
      await adminClient.query(
        `ALTER ROLE ${appIdent} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD ${appPassLit}`
      );
    }

    await adminClient.query(`GRANT CONNECT ON DATABASE ${dbIdent} TO ${appIdent}`);
    try {
      await adminClient.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
    } catch {
      // Pada layanan Managed Cloud Postgres tertentu, kepemilikan skema public dikelola oleh role platform
    }
    try {
      await adminClient.query(`REVOKE CREATE ON SCHEMA public FROM ${appIdent}`);
    } catch {
      // Role baru secara default tidak memiliki hak CREATE pada skema public
    }
    await adminClient.query(`GRANT USAGE ON SCHEMA public TO ${appIdent}`);
    await adminClient.query(
      `GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE ${APP_TABLES.join(', ')} TO ${appIdent}`
    );
    await adminClient.query(
      `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${appIdent}`
    );

    const verifyRes = await adminClient.query(
      `SELECT rolname AS db_user, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
       FROM pg_roles WHERE rolname = $1`,
      [cfg.APP_DB_USER]
    );
    assertLeastPrivilegeRole(verifyRes.rows[0]);
    return verifyRes.rows[0];
  } finally {
    await adminClient.end().catch(() => {});
  }
}

function getPool() {
  const cfg = readConfig();
  if (!cfg.HAS_PG_CREDENTIALS || cfg.RUNTIME_USES_SUPERUSER_CONFIG) {
    return null;
  }
  if (!pool || poolConnStr !== cfg.DATABASE_URL) {
    if (pool) {
      pool.end().catch(() => {});
    }
    poolConnStr = cfg.DATABASE_URL;
    pool = new Pool(buildPgConnectionOptions(cfg.DATABASE_URL, true));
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

async function verifyAndInitRuntimePool() {
  const p = getPool();
  if (!p) return false;

  const roleRes = await p.query(
    `SELECT
       current_user AS db_user,
       r.rolsuper,
       r.rolbypassrls,
       r.rolcreatedb,
       r.rolcreaterole,
       r.rolreplication,
       current_setting('server_version') AS ver
     FROM pg_roles r
     WHERE r.rolname = current_user`
  );
  const roleRow = roleRes.rows[0];

  // Tolak keras jika akun runtime masih memiliki SUPERUSER atau BYPASSRLS!
  assertLeastPrivilegeRole(roleRow);

  const cfg = readConfig();
  const hostTag = isLocalPostgresUrl(cfg.DATABASE_URL) ? 'Docker' : 'Cloud SSL';
  const ver = roleRow.ver || '16';
  pgVersionLabel = `PostgreSQL ${ver.split(' ')[0]} (${hostTag} • Role: ${roleRow.db_user} [NOSUPERUSER, NOBYPASSRLS])`;
  activeRoleSecurity = {
    db_user: roleRow.db_user,
    rolsuper: Boolean(roleRow.rolsuper),
    rolbypassrls: Boolean(roleRow.rolbypassrls),
    rolcreatedb: Boolean(roleRow.rolcreatedb),
    rolcreaterole: Boolean(roleRow.rolcreaterole),
    rolreplication: Boolean(roleRow.rolreplication),
    least_privilege_verified: true,
  };

  const countRes = await p.query('SELECT COUNT(*)::int AS cnt FROM users');
  if ((countRes.rows[0]?.cnt || 0) === 0) {
    await seedPostgresData();
  }

  pgReady = true;
  return true;
}

async function ensurePostgresReady(forceProbe = false) {
  const cfg = readConfig();
  if (!cfg.HAS_PG_CREDENTIALS || cfg.RUNTIME_USES_SUPERUSER_CONFIG) {
    pgReady = false;
    if (cfg.RUNTIME_USES_SUPERUSER_CONFIG && (cfg.isProduction || cfg.DB_MODE === 'postgres')) {
      throw new Error(
        'Pelanggaran Least-Privilege DB: DATABASE_URL tidak boleh memakai akun superuser POSTGRES_USER.'
      );
    }
    return false;
  }

  if (pgReady && pool && poolConnStr === cfg.DATABASE_URL) return true;
  if (!forceProbe && Date.now() - lastProbeFailedAt < 4000) {
    return false;
  }

  try {
    return await verifyAndInitRuntimePool();
  } catch (firstErr) {
    // Jika pelanggaran hak istimewa (mis. user salah mengisi superuser ke DATABASE_URL), lempar langsung bila strict!
    if (firstErr && firstErr.code === 'DB_PRIVILEGE_VIOLATION') {
      pgReady = false;
      lastProbeFailedAt = Date.now();
      if (cfg.isProduction || cfg.DB_MODE === 'postgres') {
        throw firstErr;
      }
      return false;
    }

    // Jika volume Docker lama belum memiliki role ziswaf_app atau tabel belum dimigrasi,
    // jalankan migrasi satu-kali via akun owner di non-production lalu hubungkan kembali sebagai ziswaf_app.
    if (!cfg.isProduction && cfg.HAS_ADMIN_PG_CREDENTIALS && cfg.APP_DB_USER && cfg.APP_DB_PASSWORD) {
      try {
        await closePostgresPool();
        await provisionLeastPrivilegeRoleAndSchema();
        return await verifyAndInitRuntimePool();
      } catch {
        // Lanjut ke penandaan gagal koneksi di bawah
      }
    }

    pgReady = false;
    lastProbeFailedAt = Date.now();
    return false;
  }
}

async function seedPostgresData() {
  const seed = createSeedState();
  // Menggunakan DELETE murni sesuai urutan Foreign Key (tanpa TRUNCATE / DDL)
  // sehingga role ziswaf_app hanya membutuhkan hak DML minimum (SELECT, INSERT, UPDATE, DELETE).
  await withPgTransaction(async (client) => {
    await client.query('DELETE FROM sessions');
    await client.query('DELETE FROM data_requests');
    await client.query('DELETE FROM access_logs');
    await client.query('DELETE FROM data_consent');
    await client.query('DELETE FROM access_requests');
    await client.query('DELETE FROM transactions');
    await client.query('DELETE FROM personal_info');
    await client.query('DELETE FROM users');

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
      engine_label: 'In-Memory Fallback (Kredensial APP_DB_USER belum diatur di .env)',
      role_security: activeRoleSecurity,
    };
  }
  return {
    connected: pgReady,
    engine_label: pgReady ? pgVersionLabel : 'In-Memory Fallback (Menunggu Docker PostgreSQL)',
    role_security: activeRoleSecurity,
  };
}

module.exports = {
  getPool,
  withPgTransaction,
  assertLeastPrivilegeRole,
  provisionLeastPrivilegeRoleAndSchema,
  ensurePostgresReady,
  seedPostgresData,
  closePostgresPool,
  getPostgresStatus,
};
