const fs = require('fs');
const path = require('path');

function loadDotEnv() {
  const envPath = path.join(__dirname, '..', '.env');
  if (!fs.existsSync(envPath)) return;
  const content = fs.readFileSync(envPath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const idx = line.indexOf('=');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadDotEnv();

function extractUrlUsername(connUrl) {
  if (!connUrl) return '';
  try {
    const u = new URL(connUrl);
    return decodeURIComponent(u.username || '');
  } catch {
    return '';
  }
}

function replaceUrlCredentials(connUrl, username, password) {
  if (!connUrl || !username || !password) return '';
  try {
    const u = new URL(connUrl);
    u.username = username;
    u.password = password;
    return u.toString();
  } catch {
    return '';
  }
}

function readConfig() {
  const NODE_ENV = (process.env.NODE_ENV || 'development').toLowerCase();
  const isProduction = NODE_ENV === 'production';
  const DB_MODE = (process.env.DB_MODE || (isProduction ? 'postgres' : 'auto')).toLowerCase();

  // CFG-01 & Least-Privilege DB Role:
  // 1) POSTGRES_USER / POSTGRES_PASSWORD = akun pemilik skema (HANYA untuk migrasi DDL / Docker init)
  // 2) APP_DB_USER / APP_DB_PASSWORD (atau DATABASE_URL) = akun runtime aplikasi (NOSUPERUSER, NOBYPASSRLS)
  const POSTGRES_HOST = process.env.POSTGRES_HOST || '127.0.0.1';
  const POSTGRES_PORT = Number(process.env.POSTGRES_PORT || 5432);
  const POSTGRES_DB = process.env.POSTGRES_DB || '';

  const POSTGRES_USER = process.env.POSTGRES_USER || '';
  const POSTGRES_PASSWORD = process.env.POSTGRES_PASSWORD || '';

  const APP_DB_USER = process.env.APP_DB_USER || '';
  const APP_DB_PASSWORD = process.env.APP_DB_PASSWORD || '';
  const DERIVE_APP_URL_FROM_INTEGRATION =
    String(process.env.DERIVE_APP_URL_FROM_INTEGRATION || 'false').toLowerCase() === 'true';

  const integrationBaseUrl =
    process.env.DATABASE_URL_UNPOOLED ||
    process.env.POSTGRES_URL_NON_POOLING ||
    process.env.DATABASE_URL ||
    process.env.POSTGRES_URL ||
    '';

  let ADMIN_DATABASE_URL =
    process.env.ADMIN_DATABASE_URL ||
    process.env.DATABASE_URL_UNPOOLED ||
    (DERIVE_APP_URL_FROM_INTEGRATION ? integrationBaseUrl : '') ||
    '';
  if (!ADMIN_DATABASE_URL && POSTGRES_USER && POSTGRES_PASSWORD && POSTGRES_DB) {
    ADMIN_DATABASE_URL = `postgresql://${encodeURIComponent(POSTGRES_USER)}:${encodeURIComponent(POSTGRES_PASSWORD)}@${POSTGRES_HOST}:${POSTGRES_PORT}/${POSTGRES_DB}`;
  }

  // Runtime aplikasi TIDAK BOLEH jatuh kembali (fallback) ke akun superuser POSTGRES_USER!
  // APP_DATABASE_URL menjadi prioritas utama; pada Vercel Marketplace (Neon/Prisma Postgres),
  // DERIVE_APP_URL_FROM_INTEGRATION membentuk koneksi runtime memakai role terbatas APP_DB_USER.
  let DATABASE_URL = process.env.APP_DATABASE_URL || '';
  if (
    !DATABASE_URL &&
    DERIVE_APP_URL_FROM_INTEGRATION &&
    integrationBaseUrl &&
    APP_DB_USER &&
    APP_DB_PASSWORD
  ) {
    DATABASE_URL = replaceUrlCredentials(integrationBaseUrl, APP_DB_USER, APP_DB_PASSWORD);
  }
  if (!DATABASE_URL) {
    DATABASE_URL = process.env.DATABASE_URL || '';
  }
  if (!DATABASE_URL && APP_DB_USER && APP_DB_PASSWORD && POSTGRES_DB) {
    DATABASE_URL = `postgresql://${encodeURIComponent(APP_DB_USER)}:${encodeURIComponent(APP_DB_PASSWORD)}@${POSTGRES_HOST}:${POSTGRES_PORT}/${POSTGRES_DB}`;
  }

  const runtimeUrlUser = extractUrlUsername(DATABASE_URL) || APP_DB_USER;
  const adminUrlUser = extractUrlUsername(ADMIN_DATABASE_URL) || POSTGRES_USER;
  const RUNTIME_USES_SUPERUSER_CONFIG = Boolean(
    runtimeUrlUser && adminUrlUser && runtimeUrlUser === adminUrlUser
  );

  const HAS_PG_CREDENTIALS = Boolean(DATABASE_URL);
  const HAS_ADMIN_PG_CREDENTIALS = Boolean(ADMIN_DATABASE_URL);

  // SEC-01 & AUTH-01: Fitur demo dikendalikan ketat oleh server dan selalu nonaktif di production.
  const ENABLE_DEMO_MODE =
    !isProduction && String(process.env.ENABLE_DEMO_MODE || 'false').toLowerCase() === 'true';
  const SHOW_DEMO_CREDENTIALS_CARD =
    ENABLE_DEMO_MODE ||
    String(process.env.SHOW_DEMO_CREDENTIALS_CARD || 'false').toLowerCase() === 'true';
  const ALLOW_PASSWORDLESS_DEMO_LOGIN =
    !isProduction &&
    String(process.env.ALLOW_PASSWORDLESS_DEMO_LOGIN || 'false').toLowerCase() === 'true';

  // AUTH-03: Konfigurasi pembatasan percobaan login (rate limit / lockout)
  const LOGIN_MAX_ATTEMPTS = Math.max(1, Number(process.env.LOGIN_MAX_ATTEMPTS || 5));
  const LOGIN_WINDOW_MS = Math.max(1000, Number(process.env.LOGIN_WINDOW_MS || 15 * 60 * 1000));
  const LOGIN_LOCKOUT_MS = Math.max(1000, Number(process.env.LOGIN_LOCKOUT_MS || 15 * 60 * 1000));

  return {
    NODE_ENV,
    isProduction,
    PORT: Number(process.env.PORT || 3000),
    HOST: process.env.HOST || '127.0.0.1',
    SESSION_TTL_MS: Number(process.env.SESSION_TTL_HOURS || 12) * 60 * 60 * 1000,
    BACKUP_RETENTION_DAYS: Number(process.env.BACKUP_RETENTION_DAYS || 30),
    KEY_VERSION: process.env.KEY_VERSION || 'v1-aes256gcm-rsaoaep2048',
    DB_MODE,
    POSTGRES_DB,
    APP_DB_USER: runtimeUrlUser,
    APP_DB_PASSWORD,
    DATABASE_URL,
    ADMIN_DATABASE_URL,
    HAS_PG_CREDENTIALS,
    HAS_ADMIN_PG_CREDENTIALS,
    RUNTIME_USES_SUPERUSER_CONFIG,
    ENABLE_DEMO_MODE,
    SHOW_DEMO_CREDENTIALS_CARD,
    ALLOW_PASSWORDLESS_DEMO_LOGIN,
    LOGIN_MAX_ATTEMPTS,
    LOGIN_WINDOW_MS,
    LOGIN_LOCKOUT_MS,
  };
}

function validateStartupConfig() {
  const cfg = readConfig();
  if ((cfg.isProduction || cfg.DB_MODE === 'postgres') && !cfg.HAS_PG_CREDENTIALS) {
    throw new Error(
      'Konfigurasi keamanan (CFG-01): DATABASE_URL atau APP_DB_USER/APP_DB_PASSWORD/POSTGRES_DB wajib diatur di environment (.env) tanpa menggunakan password bawaan kode.'
    );
  }
  if (cfg.RUNTIME_USES_SUPERUSER_CONFIG) {
    throw new Error(
      'Konfigurasi keamanan Least-Privilege DB: Akun runtime aplikasi (DATABASE_URL / APP_DB_USER) tidak boleh sama dengan akun superuser/owner (POSTGRES_USER). Gunakan akun khusus non-superuser tanpa BYPASSRLS.'
    );
  }
  return cfg;
}

module.exports = {
  ...readConfig(),
  readConfig,
  validateStartupConfig,
};
