const {
  provisionLeastPrivilegeRoleAndSchema,
  ensurePostgresReady,
  closePostgresPool,
  getPostgresStatus,
} = require('./postgres');

async function main() {
  const roleInfo = await provisionLeastPrivilegeRoleAndSchema();
  const ready = await ensurePostgresReady(true);
  if (!ready) {
    throw new Error('Gagal memverifikasi koneksi runtime menggunakan akun aplikasi terbatas.');
  }
  const status = getPostgresStatus();
  console.log('======================================================================');
  console.log('[OK] Migrasi Skema & Role Least-Privilege PostgreSQL Berhasil!');
  console.log(` - Akun Runtime Aplikasi : ${roleInfo.db_user}`);
  console.log(` - SUPERUSER (rolsuper)  : ${roleInfo.rolsuper}`);
  console.log(` - BYPASSRLS             : ${roleInfo.rolbypassrls}`);
  console.log(` - CREATEDB              : ${roleInfo.rolcreatedb}`);
  console.log(` - CREATEROLE            : ${roleInfo.rolcreaterole}`);
  console.log(` - Status Engine         : ${status.engine_label}`);
  console.log('======================================================================');
  await closePostgresPool();
}

main().catch(async (err) => {
  console.error('[ERROR] Gagal menjalankan migrasi role PostgreSQL:', err.message);
  await closePostgresPool();
  process.exit(1);
});
