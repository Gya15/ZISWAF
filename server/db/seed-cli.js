const { ensurePostgresReady, seedPostgresData, closePostgresPool, getPostgresStatus } = require('./postgres');

async function main() {
  const ready = await ensurePostgresReady(true);
  if (!ready) {
    console.error('[ERROR] Tidak dapat terhubung ke PostgreSQL di Docker.');
    console.error('Pastikan Docker Desktop aktif dan jalankan: npm run db:up');
    process.exit(1);
  }
  await seedPostgresData();
  console.log(`[OK] Skema & data awal ZISWAF Digital Amanah berhasil dimuat ke ${getPostgresStatus().engine_label}.`);
  await closePostgresPool();
}

main().catch(async (err) => {
  console.error('[ERROR] Gagal menjalankan seed PostgreSQL:', err.message);
  await closePostgresPool();
  process.exit(1);
});
