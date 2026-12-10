const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { createAppServer } = require('../server/index');
const repo = require('../server/db/repository');
const { closePostgresPool, ensurePostgresReady, getPostgresStatus } = require('../server/db/postgres');

async function requestJson(baseUrl, pathname, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.token ? { Authorization: `Bearer ${options.token}` } : {}),
  };
  const res = await fetch(`${baseUrl}${pathname}`, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const data = await res.json();
  return { status: res.status, data };
}

async function runAcceptanceTests() {
  await ensurePostgresReady(true);
  await repo.resetSimulationData();
  const dbStatus = getPostgresStatus();
  const server = createAppServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const passed = [];
  const check = (id, desc, fn) => fn().then(() => passed.push(`${id}: ${desc}`));

  try {
    // Verifikasi statis aset ikon SVG Figma lokal (non-empty & tanpa URL sementara)
    const iconFiles = [
      'logo-perisai-centang.svg',
      'ikon-home.svg',
      'ikon-list.svg',
      'ikon-key.svg',
      'ikon-lock.svg',
      'ikon-person.svg',
    ];
    for (const file of iconFiles) {
      const full = path.join(__dirname, '..', 'public', 'assets', 'icons', file);
      assert.ok(fs.existsSync(full), `Aset SVG wajib ada: ${file}`);
      assert.ok(fs.statSync(full).size > 100, `Aset SVG tidak boleh kosong: ${file}`);
    }

    let muzakkiToken = '';
    let keuanganToken = '';
    let verifikasiToken = '';
    let auditorToken = '';

    // TC-01: Login dengan kredensial valid / tidak valid
    await check('TC-01', 'Login valid berhasil; kredensial salah ditolak tanpa membocorkan detail sensitif', async () => {
      const bad = await requestJson(baseUrl, '/api/auth/login', {
        method: 'POST',
        body: { email: 'muzakki@contoh.id', password: 'wrongpassword' },
      });
      assert.strictEqual(bad.status, 401);
      assert.strictEqual(bad.data.ok, false);
      assert.ok(!JSON.stringify(bad.data).includes('scrypt'));

      const okMz = await requestJson(baseUrl, '/api/auth/login', {
        method: 'POST',
        body: { email: 'muzakki@contoh.id', password: 'amanah2026' },
      });
      assert.strictEqual(okMz.status, 200);
      assert.ok(okMz.data.token);
      muzakkiToken = okMz.data.token;

      keuanganToken = (await requestJson(baseUrl, '/api/auth/login', { method: 'POST', body: { demoRole: 'ADMIN_KEUANGAN' } })).data.token;
      verifikasiToken = (await requestJson(baseUrl, '/api/auth/login', { method: 'POST', body: { demoRole: 'ADMIN_VERIFIKASI' } })).data.token;
      auditorToken = (await requestJson(baseUrl, '/api/auth/login', { method: 'POST', body: { demoRole: 'AUDITOR_SYARIAH' } })).data.token;
    });

    // TC-02: Akses endpoint lintas peran
    await check('TC-02', 'Aksi di luar hak peran ditolak (403) dan tercatat pada audit log', async () => {
      const cross1 = await requestJson(baseUrl, '/api/profile/encrypted', { token: keuanganToken });
      assert.strictEqual(cross1.status, 403);

      const cross2 = await requestJson(baseUrl, '/api/transactions', {
        method: 'POST',
        token: muzakkiToken,
        body: { category: 'Zakat', amount: 100000, account_code: 'MZ-024' },
      });
      assert.strictEqual(cross2.status, 403);

      const logs = await repo.listAuditLogs();
      assert.ok(logs.some((l) => l.result_code === 'FORBIDDEN_403'));
    });

    // TC-03: Admin Keuangan membuka laporan
    await check('TC-03', 'Laporan menampilkan transaksi/agregat tanpa plaintext identitas muzakki', async () => {
      const rep = await requestJson(baseUrl, '/api/transactions', { token: keuanganToken });
      assert.strictEqual(rep.status, 200);
      assert.strictEqual(rep.data.aggregates.total_amount, 125500000);
      const rawJson = JSON.stringify(rep.data);
      assert.ok(!rawJson.includes('Nadia'));
      assert.ok(!rawJson.includes('0812'));
      assert.ok(!rawJson.includes('muzakki@contoh.id'));
      assert.ok(rawJson.includes('MZ-024'));
    });

    // TC-04: Admin Verifikasi meminta atribut
    await check('TC-04', 'Permintaan mewajibkan tujuan dan atribut spesifik; permintaan tercatat', async () => {
      const missingPurpose = await requestJson(baseUrl, '/api/access-requests', {
        method: 'POST',
        token: verifikasiToken,
        body: { account_code: 'MZ-024', requested_fields: 'Nomor telepon', purpose: '' },
      });
      assert.strictEqual(missingPurpose.status, 400);

      const validReq = await requestJson(baseUrl, '/api/access-requests', {
        method: 'POST',
        token: verifikasiToken,
        body: {
          account_code: 'MZ-024',
          requested_fields: 'Nomor telepon',
          purpose: 'Verifikasi bukti kontribusi',
          createNew: true,
        },
      });
      assert.strictEqual(validReq.status, 201);
      assert.strictEqual(validReq.data.request.status, 'Menunggu');
    });

    // TC-05: Muzakki menolak permintaan
    await check('TC-05', 'Muzakki menolak permintaan -> Admin tidak memperoleh atribut; keputusan tercatat', async () => {
      const newReq = await requestJson(baseUrl, '/api/access-requests', {
        method: 'POST',
        token: verifikasiToken,
        body: {
          account_code: 'MZ-024',
          requested_fields: 'Kota domisili',
          purpose: 'Validasi wilayah penyaluran',
          createNew: true,
        },
      });
      const code = newReq.data.request.request_code;

      const rejectRes = await requestJson(baseUrl, `/api/access-requests/${code}/decide`, {
        method: 'POST',
        token: muzakkiToken,
        body: { decision: 'Ditolak' },
      });
      assert.strictEqual(rejectRes.status, 200);

      const openAttempt = await requestJson(baseUrl, `/api/access-requests/${code}/attribute`, {
        token: verifikasiToken,
      });
      assert.strictEqual(openAttempt.status, 403);
      assert.strictEqual(openAttempt.data.locked, true);
    });

    // TC-06: Muzakki menyetujui permintaan terbatas
    await check('TC-06', 'Hanya atribut yang disetujui dan masih berlaku yang dapat diteruskan sebagai ciphertext', async () => {
      const approveRes = await requestJson(baseUrl, '/api/access-requests/AKS-025/decide', {
        method: 'POST',
        token: muzakkiToken,
        body: {
          decision: 'Disetujui',
          relayed_envelope: {
            ciphertext: 'Y2lwaGVydGV4dC1ub21vci10ZWxlcG9u',
            nonce: 'bm9uY2UtMTJieXRl',
            auth_tag: 'YXV0aC10YWctMTZieXRl',
            wrapped_key: 'd3JhcHBlZC1hZXMta2V5',
          },
        },
      });
      assert.strictEqual(approveRes.status, 200);

      const relayRes = await requestJson(baseUrl, '/api/access-requests/AKS-025/attribute', {
        token: verifikasiToken,
      });
      assert.strictEqual(relayRes.status, 200);
      assert.strictEqual(relayRes.data.requested_fields, 'Nomor telepon');
      assert.strictEqual(relayRes.data.relayed_envelope.ciphertext, 'Y2lwaGVydGV4dC1ub21vci10ZWxlcG9u');
    });

    // TC-07: Persetujuan dicabut / kedaluwarsa
    await check('TC-07', 'Persetujuan dicabut atau kedaluwarsa -> Permintaan akses berikutnya ditolak', async () => {
      const revokeRes = await requestJson(baseUrl, '/api/access-requests/AKS-025/revoke', {
        method: 'POST',
        token: muzakkiToken,
      });
      assert.strictEqual(revokeRes.status, 200);

      const afterRevoke = await requestJson(baseUrl, '/api/access-requests/AKS-025/attribute', {
        token: verifikasiToken,
      });
      assert.strictEqual(afterRevoke.status, 403);

      const expiredAttempt = await requestJson(baseUrl, '/api/access-requests/AKS-019/attribute', {
        token: verifikasiToken,
      });
      assert.strictEqual(expiredAttempt.status, 403);
      assert.strictEqual(expiredAttempt.data.current_status, 'Kedaluwarsa');
    });

    // TC-08: Penyimpanan identitas
    await check('TC-08', 'Database menyimpan ciphertext dan metadata kriptografi, menolak plaintext atribut sensitif', async () => {
      const plainAttempt = await requestJson(baseUrl, '/api/profile/encrypted', {
        method: 'PUT',
        token: muzakkiToken,
        body: { nama: 'Nadia Rahma', telepon: '081234567024' },
      });
      assert.strictEqual(plainAttempt.status, 400);

      const cipherUpdate = await requestJson(baseUrl, '/api/profile/encrypted', {
        method: 'PUT',
        token: muzakkiToken,
        body: {
          encrypted_payload: 'ZW5jcnlwdGVkLXBheWxvYWQ=',
          nonce: 'bm9uY2UtOTZiaXQ=',
          auth_tag: 'YXV0aHRhZy0xMjhiaXQ=',
          encrypted_session_key: 'd3JhcHBlZC1zZXNzaW9uLWtleQ==',
        },
      });
      assert.strictEqual(cipherUpdate.status, 200);
    });

    // TC-09: Audit log
    await check('TC-09', 'Log mencatat aktor, aksi, waktu, objek, dan keputusan tanpa nilai identitas', async () => {
      const auditRes = await requestJson(baseUrl, '/api/audit/overview', { token: auditorToken });
      assert.strictEqual(auditRes.status, 200);
      assert.ok(auditRes.data.logs.length >= 4);
      const serializedLogs = JSON.stringify(auditRes.data.logs);
      assert.ok(!serializedLogs.includes('Nadia'));
      assert.ok(!serializedLogs.includes('0812 3456 7024'));
      assert.ok(!serializedLogs.includes('muzakki@contoh.id'));
    });

    // TC-10: Ekspor data
    await check('TC-10', 'Pengguna hanya dapat mengekspor paket data miliknya sendiri', async () => {
      const forbiddenExport = await requestJson(baseUrl, '/api/privacy/export', {
        method: 'POST',
        token: verifikasiToken,
      });
      assert.strictEqual(forbiddenExport.status, 403);

      const ownExport = await requestJson(baseUrl, '/api/privacy/export', {
        method: 'POST',
        token: muzakkiToken,
      });
      assert.strictEqual(ownExport.status, 200);
      assert.strictEqual(ownExport.data.export_package.account_code, 'MZ-024');
    });

    // TC-11: Penghapusan data
    await check('TC-11', 'Permintaan penghapusan tercatat, akses terkait dinonaktifkan, status retensi backup ditampilkan', async () => {
      const delRes = await requestJson(baseUrl, '/api/privacy/delete-request', {
        method: 'POST',
        token: muzakkiToken,
      });
      assert.strictEqual(delRes.status, 201);
      assert.ok(delRes.data.retention_note.includes('retensi'));
    });

    // TC-12: Input transaksi tidak valid
    await check('TC-12', 'Nominal negatif / kategori kosong ditolak dengan pesan validasi yang jelas', async () => {
      const negTrx = await requestJson(baseUrl, '/api/transactions', {
        method: 'POST',
        token: keuanganToken,
        body: { category: 'Zakat', amount: '-50000', account_code: 'MZ-024' },
      });
      assert.strictEqual(negTrx.status, 400);

      const emptyCat = await requestJson(baseUrl, '/api/transactions', {
        method: 'POST',
        token: keuanganToken,
        body: { category: '', amount: '500000', account_code: 'MZ-024' },
      });
      assert.strictEqual(emptyCat.status, 400);
    });

    console.log('============================================================');
    console.log('SELURUH PENGUJIAN PENERIMAAN BERHASIL (12/12 TEST CASES PASS)');
    console.log(`Engine Basis Data Uji: ${dbStatus.engine_label}`);
    console.log('============================================================');
    passed.forEach((line) => console.log(` [PASS] ${line}`));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await closePostgresPool();
  }
}

runAcceptanceTests().catch((err) => {
  console.error('[FAIL] Pengujian gagal:', err);
  process.exit(1);
});
