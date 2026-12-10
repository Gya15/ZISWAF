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

const POSTGRES_USER = process.env.POSTGRES_USER || 'ziswaf_admin';
const POSTGRES_PASSWORD = process.env.POSTGRES_PASSWORD || 'amanah_db_2026';
const POSTGRES_HOST = process.env.POSTGRES_HOST || '127.0.0.1';
const POSTGRES_PORT = Number(process.env.POSTGRES_PORT || 5432);
const POSTGRES_DB = process.env.POSTGRES_DB || 'ziswaf_amanah';

module.exports = {
  PORT: Number(process.env.PORT || 3000),
  HOST: process.env.HOST || '127.0.0.1',
  SESSION_TTL_MS: Number(process.env.SESSION_TTL_HOURS || 12) * 60 * 60 * 1000,
  BACKUP_RETENTION_DAYS: Number(process.env.BACKUP_RETENTION_DAYS || 30),
  KEY_VERSION: process.env.KEY_VERSION || 'v1-aes256gcm-rsaoaep2048',
  DB_MODE: (process.env.DB_MODE || 'auto').toLowerCase(),
  DATABASE_URL:
    process.env.DATABASE_URL ||
    `postgresql://${encodeURIComponent(POSTGRES_USER)}:${encodeURIComponent(POSTGRES_PASSWORD)}@${POSTGRES_HOST}:${POSTGRES_PORT}/${POSTGRES_DB}`,
  PG_CONFIG: {
    host: POSTGRES_HOST,
    port: POSTGRES_PORT,
    user: POSTGRES_USER,
    password: POSTGRES_PASSWORD,
    database: POSTGRES_DB,
  },
};
