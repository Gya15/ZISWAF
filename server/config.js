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

function readConfig() {
  const NODE_ENV = (process.env.NODE_ENV || 'development').toLowerCase();
  const isProduction = NODE_ENV === 'production';
  const DB_MODE = (process.env.DB_MODE || (isProduction ? 'postgres' : 'auto')).toLowerCase();

  // CFG-01: Tidak menggunakan password database bawaan di dalam kode sumber.
  const POSTGRES_USER = process.env.POSTGRES_USER || '';
  const POSTGRES_PASSWORD = process.env.POSTGRES_PASSWORD || '';
  const POSTGRES_HOST = process.env.POSTGRES_HOST || '127.0.0.1';
  const POSTGRES_PORT = Number(process.env.POSTGRES_PORT || 5432);
  const POSTGRES_DB = process.env.POSTGRES_DB || '';

  let DATABASE_URL = process.env.DATABASE_URL || '';
  if (!DATABASE_URL && POSTGRES_USER && POSTGRES_PASSWORD && POSTGRES_DB) {
    DATABASE_URL = `postgresql://${encodeURIComponent(POSTGRES_USER)}:${encodeURIComponent(POSTGRES_PASSWORD)}@${POSTGRES_HOST}:${POSTGRES_PORT}/${POSTGRES_DB}`;
  }

  const HAS_PG_CREDENTIALS = Boolean(DATABASE_URL);

  // SEC-01 & AUTH-01: Fitur demo dikendalikan ketat oleh server dan selalu nonaktif di production.
  const ENABLE_DEMO_MODE =
    !isProduction && String(process.env.ENABLE_DEMO_MODE || 'false').toLowerCase() === 'true';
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
    DATABASE_URL,
    HAS_PG_CREDENTIALS,
    ENABLE_DEMO_MODE,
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
      'Konfigurasi keamanan (CFG-01): DATABASE_URL atau POSTGRES_USER/POSTGRES_PASSWORD/POSTGRES_DB wajib diatur di environment (.env) tanpa menggunakan password bawaan kode.'
    );
  }
  return cfg;
}

module.exports = {
  ...readConfig(),
  readConfig,
  validateStartupConfig,
};
