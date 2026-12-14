#!/bin/sh
set -e

if [ -z "$APP_DB_USER" ] || [ -z "$APP_DB_PASSWORD" ]; then
  echo "[ERROR] APP_DB_USER dan APP_DB_PASSWORD wajib diatur pada environment (.env)" >&2
  exit 1
fi

if [ "$APP_DB_USER" = "$POSTGRES_USER" ]; then
  echo "[ERROR] APP_DB_USER tidak boleh sama dengan akun superuser POSTGRES_USER" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v app_user="$APP_DB_USER" \
  -v app_password="$APP_DB_PASSWORD" \
  -v db_name="$POSTGRES_DB" <<'EOSQL'
SELECT format(
  'DO $body$ BEGIN
     IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %L) THEN
       CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L;
     ELSE
       ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L;
     END IF;
   END $body$;',
  :'app_user', :'app_user', :'app_password', :'app_user', :'app_password'
) \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I;', :'db_name', :'app_user') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('REVOKE CREATE ON SCHEMA public FROM %I;', :'app_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I;', :'app_user') \gexec

SELECT format(
  'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
     roles,
     users,
     personal_info,
     transactions,
     access_requests,
     data_consent,
     access_logs,
     data_requests,
     sessions
   TO %I;',
  :'app_user'
) \gexec

SELECT format(
  'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I;',
  :'app_user'
) \gexec
EOSQL

echo "[OK] Role aplikasi terbatas '$APP_DB_USER' (NOSUPERUSER, NOBYPASSRLS) berhasil dikonfigurasi."
