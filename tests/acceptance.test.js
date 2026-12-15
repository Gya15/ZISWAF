const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { createAppServer } = require('../server/index');
const { readConfig, validateStartupConfig } = require('../server/config');
const repo = require('../server/db/repository');
const {
  closePostgresPool,
  ensurePostgresReady,
  getPostgresStatus,
  assertLeastPrivilegeRole,
} = require('../server/db/postgres');
const { resetLoginRateLimiter } = require('../server/security/rateLimiter');
const { assertNoPlaintextIdentity } = require('../server/services/auditService');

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
  return { status: res.status, headers: res.headers, data };
}

async function runAcceptanceTests() {
  // Pastikan konfigurasi lingkungan uji deterministik
  process.env.ENABLE_DEMO_MODE = 'true';
  process.env.ALLOW_PASSWORDLESS_DEMO_LOGIN = 'false';

  await ensurePostgresReady(true);
  await repo.resetSimulationData();
  resetLoginRateLimiter();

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

    // ========================================================================
    // BAGIAN 1: SKENARIO UJI PROPOSAL (TC-01 s.d. TC-12)
    // ========================================================================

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

      keuanganToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'keuangan@amanah.id', password: 'amanah2026' },
        })
      ).data.token;

      verifikasiToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'verifikasi@amanah.id', password: 'amanah2026' },
        })
      ).data.token;

      auditorToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'auditor@amanah.id', password: 'amanah2026' },
        })
      ).data.token;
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

    // TC-13: Muzakki dapat menunaikan kontribusi ZISWAF mandiri untuk akunnya sendiri (tanpa impersonasi & tetap pseudonim)
    await check('TC-13', 'Muzakki dapat menunaikan kontribusi ZISWAF mandiri dan tercatat pseudonim pada laporan agregat', async () => {
      // Peran selain Muzakki tidak boleh memakai endpoint kontribusi mandiri Muzakki
      const financeBlocked = await requestJson(baseUrl, '/api/muzakki/contributions', {
        method: 'POST',
        token: keuanganToken,
        body: { category: 'Wakaf', amount: '350000', payment_method: 'QRIS' },
      });
      assert.strictEqual(financeBlocked.status, 403);

      // Muzakki menunaikan Wakaf via QRIS (percobaan menyisipkan account_code lain diabaikan server)
      const contribRes = await requestJson(baseUrl, '/api/muzakki/contributions', {
        method: 'POST',
        token: muzakkiToken,
        body: {
          category: 'Wakaf',
          amount: 'Rp 350.000',
          payment_method: 'QRIS',
          account_code: 'MZ-019',
        },
      });
      assert.strictEqual(contribRes.status, 201);
      assert.strictEqual(contribRes.data.transaction.account_code, 'MZ-024');
      assert.strictEqual(contribRes.data.transaction.category, 'Wakaf');
      assert.strictEqual(contribRes.data.transaction.amount, 350000);
      assert.strictEqual(contribRes.data.transaction.payment_method, 'QRIS');

      // Riwayat Muzakki langsung bertambah
      const mzList = await requestJson(baseUrl, '/api/transactions', { token: muzakkiToken });
      assert.strictEqual(mzList.status, 200);
      assert.ok(
        mzList.data.transactions.some(
          (t) => t.reference_code === contribRes.data.transaction.reference_code
        )
      );

      // Laporan agregat Admin Keuangan ikut terbarui secara pseudonim tanpa bocor PII
      const finReport = await requestJson(baseUrl, '/api/transactions', { token: keuanganToken });
      assert.strictEqual(finReport.status, 200);
      assert.strictEqual(finReport.data.aggregates.total_amount, 125850000);
      assert.ok(!JSON.stringify(finReport.data).includes('muzakki@contoh.id'));
    });

    // ========================================================================
    // BAGIAN 2: REGRESI TEMUAN AUDIT QA (12/12 TEMUAN QA)
    // ========================================================================

    // QA-SEC-01: Endpoint reset simulasi wajib autentikasi peran khusus & mode demo aktif
    await check('QA-SEC-01', 'Reset simulasi menolak akses tanpa login (401), menolak Muzakki (403), dan nonaktif di production', async () => {
      const unauthReset = await requestJson(baseUrl, '/api/demo/reset', { method: 'POST' });
      assert.strictEqual(unauthReset.status, 401);

      const mzReset = await requestJson(baseUrl, '/api/demo/reset', {
        method: 'POST',
        token: muzakkiToken,
      });
      assert.strictEqual(mzReset.status, 403);

      // Saat ENABLE_DEMO_MODE dimatikan / production, petugas pun ditolak
      process.env.ENABLE_DEMO_MODE = 'false';
      const prodReset = await requestJson(baseUrl, '/api/demo/reset', {
        method: 'POST',
        token: auditorToken,
      });
      assert.strictEqual(prodReset.status, 403);
      process.env.ENABLE_DEMO_MODE = 'true';

      // Saat ENABLE_DEMO_MODE=true, Auditor Syariah terautentikasi dapat mereset & tercatat di audit log
      const staffReset = await requestJson(baseUrl, '/api/demo/reset', {
        method: 'POST',
        token: auditorToken,
      });
      assert.strictEqual(staffReset.status, 200);

      // Login ulang pasca-reset karena tabel sessions ikut dibersihkan
      muzakkiToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'muzakki@contoh.id', password: 'amanah2026' },
        })
      ).data.token;
      keuanganToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'keuangan@amanah.id', password: 'amanah2026' },
        })
      ).data.token;
      verifikasiToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'verifikasi@amanah.id', password: 'amanah2026' },
        })
      ).data.token;
      auditorToken = (
        await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'auditor@amanah.id', password: 'amanah2026' },
        })
      ).data.token;
    });

    // QA-SEC-02: Endpoint inspeksi kriptografi dibatasi hak akses RBAC
    await check('QA-SEC-02', 'Inspeksi kriptografi menolak akses tanpa login (401) dan menolak peran tidak berwenang (403)', async () => {
      const unauthInspect = await requestJson(baseUrl, '/api/crypto/inspect');
      assert.strictEqual(unauthInspect.status, 401);

      const financeInspect = await requestJson(baseUrl, '/api/crypto/inspect', {
        token: keuanganToken,
      });
      assert.strictEqual(financeInspect.status, 403);

      const auditorInspect = await requestJson(baseUrl, '/api/crypto/inspect', {
        token: auditorToken,
      });
      assert.strictEqual(auditorInspect.status, 200);
      assert.strictEqual(auditorInspect.data.zero_knowledge_proof.viewer_role, 'Auditor Syariah');
    });

    // QA-AUTH-01: Login menggunakan mode demo tanpa kata sandi dinonaktifkan
    await check('QA-AUTH-01', 'Login mode demo tanpa kata sandi (demoRole) ditolak (403) secara default', async () => {
      const demoAttempt = await requestJson(baseUrl, '/api/auth/login', {
        method: 'POST',
        body: { demoRole: 'ADMIN_KEUANGAN' },
      });
      assert.strictEqual(demoAttempt.status, 403);
    });

    // QA-AUTH-02: Status akun diperiksa saat login dan validasi sesi
    await check('QA-AUTH-02', 'Akun nonaktif (INACTIVE) ditolak saat login (403) dan sesi lamanya dihentikan', async () => {
      const m19LoginOk = await requestJson(baseUrl, '/api/auth/login', {
        method: 'POST',
        body: { email: 'm19@contoh.id', password: 'amanah2026' },
      });
      assert.strictEqual(m19LoginOk.status, 200);
      const m19OldToken = m19LoginOk.data.token;

      // Nonaktifkan akun MZ-019
      const disableRes = await requestJson(baseUrl, '/api/users/MZ-019/status', {
        method: 'PATCH',
        token: verifikasiToken,
        body: { account_status: 'INACTIVE' },
      });
      assert.strictEqual(disableRes.status, 200);

      // Sesi lama langsung ditolak
      const meCheck = await requestJson(baseUrl, '/api/auth/me', { token: m19OldToken });
      assert.strictEqual(meCheck.status, 401);

      // Login baru dengan kata sandi benar tetap ditolak karena akun INACTIVE
      const m19LoginBlocked = await requestJson(baseUrl, '/api/auth/login', {
        method: 'POST',
        body: { email: 'm19@contoh.id', password: 'amanah2026' },
      });
      assert.strictEqual(m19LoginBlocked.status, 403);

      // Aktifkan kembali MZ-019
      await requestJson(baseUrl, '/api/users/MZ-019/status', {
        method: 'PATCH',
        token: verifikasiToken,
        body: { account_status: 'ACTIVE' },
      });
    });

    // QA-AUTH-03: Pembatasan percobaan login berulang (Rate Limiting 429)
    await check('QA-AUTH-03', 'Percobaan login salah berulang dibatasi dengan HTTP 429 Too Many Requests & Retry-After', async () => {
      resetLoginRateLimiter();
      for (let i = 0; i < 5; i++) {
        const failRes = await requestJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'm62@contoh.id', password: 'salah-' + i },
        });
        assert.strictEqual(failRes.status, 401);
      }

      const sixthAttempt = await requestJson(baseUrl, '/api/auth/login', {
        method: 'POST',
        body: { email: 'm62@contoh.id', password: 'amanah2026' },
      });
      assert.strictEqual(sixthAttempt.status, 429);
      assert.ok(sixthAttempt.headers.get('retry-after'));
      resetLoginRateLimiter();
    });

    // QA-SEC-03: Private key tidak disimpan di localStorage (menggunakan IndexedDB non-extractable CryptoKey)
    await check('QA-SEC-03', 'Modul kriptografi klien menyimpan CryptoKey non-extractable (extractable: false) di IndexedDB tanpa localStorage.setItem', async () => {
      const cryptoSource = fs.readFileSync(
        path.join(__dirname, '..', 'public', 'js', 'crypto.js'),
        'utf8'
      );
      assert.ok(!cryptoSource.includes('localStorage.setItem'), 'Tidak boleh menyimpan kunci di localStorage');
      assert.ok(cryptoSource.includes('indexedDB.open'), 'Wajib menggunakan IndexedDB keystore');
      assert.ok(
        /generateKey\(\s*\{[\s\S]*?name:\s*'RSA-OAEP'[\s\S]*?\},\s*false\s*,/.test(cryptoSource),
        'Private key RSA-OAEP wajib dibuat dengan extractable = false'
      );
    });

    // QA-AUD-01: Pencatatan audit tidak dapat dilewati dari sisi pengguna (silentBootstrap diabaikan)
    await check('QA-AUD-01', 'Parameter silentBootstrap dari klien tidak dapat melewati pencatatan audit server', async () => {
      const beforeCount = (await repo.listAuditLogs()).length;
      const updateRes = await requestJson(baseUrl, '/api/profile/encrypted', {
        method: 'PUT',
        token: muzakkiToken,
        body: {
          encrypted_payload: 'Y2lwaGVydGV4dC11amlxYQ==',
          nonce: 'bm9uY2UtdWppcWE=',
          auth_tag: 'dGFnLXVqaXFh',
          encrypted_session_key: 'd3JhcHBlZC11amlxYQ==',
          silentBootstrap: true,
        },
      });
      assert.strictEqual(updateRes.status, 200);
      const afterLogs = await repo.listAuditLogs();
      assert.strictEqual(afterLogs.length, beforeCount + 1);
    });

    // QA-AUD-02: Pemeriksaan data pribadi menyeluruh pada log audit (nama kolom variasi & pola nilai PII)
    await check('QA-AUD-02', 'Filter DLP audit menolak variasi nama field PII, email, telepon, NIK 16 digit, & hash rahasia', async () => {
      assert.throws(() =>
        assertNoPlaintextIdentity({
          action: 'Uji',
          fullName: 'Nadia Rahma',
        })
      );
      assert.throws(() =>
        assertNoPlaintextIdentity({
          action: 'Uji',
          no_telp_pengguna: '081234567890',
        })
      );
      assert.throws(() =>
        assertNoPlaintextIdentity({
          action: 'Kontak muzakki@contoh.id diakses',
        })
      );
      assert.throws(() =>
        assertNoPlaintextIdentity({
          purpose: 'Verifikasi nomor 0812 3456 7024',
        })
      );
      assert.throws(() =>
        assertNoPlaintextIdentity({
          purpose: 'Cek NIK 3273011234560001',
        })
      );
    });

    // QA-DB-01: Kolom request_id pada data_consent memiliki batasan UNIQUE (1:1)
    await check('QA-DB-01', 'Tabel data_consent menerapkan UNIQUE pada request_id sehingga tidak terjadi duplikasi persetujuan', async () => {
      const schemaText = fs.readFileSync(
        path.join(__dirname, '..', 'database', 'schema.sql'),
        'utf8'
      );
      assert.ok(
        /CREATE TABLE IF NOT EXISTS data_consent[\s\S]*?request_id\s+UUID\s+NOT NULL\s+UNIQUE/i.test(
          schemaText
        ),
        'schema.sql wajib memiliki UNIQUE pada data_consent.request_id'
      );

      await requestJson(baseUrl, '/api/access-requests/AKS-025/decide', {
        method: 'POST',
        token: muzakkiToken,
        body: {
          decision: 'Disetujui',
          relayed_envelope: {
            ciphertext: 'Y2lwaGVyLWRiMDE=',
            nonce: 'bm9uY2UtZGIwMQ==',
            auth_tag: 'dGFnLWRiMDE=',
            wrapped_key: 'a2V5LWRiMDE=',
          },
        },
      });

      const aks025 = await repo.findAccessRequestByCode('AKS-025');
      const allConsents = await repo.listDataConsents();
      const matchingConsents = allConsents.filter((c) => c.request_id === aks025.request_id);
      assert.strictEqual(matchingConsents.length, 1);
    });

    // QA-DB-02: Proses pencabutan persetujuan menggunakan transaksi atomik (rollback jika terjadi kegagalan)
    await check('QA-DB-02', 'Pencabutan persetujuan berjalan dalam transaksi atomik dan rollback utuh jika terjadi kegagalan', async () => {
      const aksBefore = await repo.findAccessRequestByCode('AKS-025');
      assert.strictEqual(aksBefore.status, 'Disetujui');

      await assert.rejects(() =>
        repo.revokeActiveConsent(aksBefore, { simulateMidTransactionError: true })
      );

      const aksAfterFail = await repo.findAccessRequestByCode('AKS-025');
      const consentsAfterFail = (await repo.listDataConsents()).find(
        (c) => c.request_id === aksBefore.request_id
      );
      assert.strictEqual(aksAfterFail.status, 'Disetujui');
      assert.strictEqual(consentsAfterFail.status, 'Disetujui');
    });

    // QA-DB-03: Status data_consent ikut diperbarui pada proses kedaluwarsa & pencabutan massal
    await check('QA-DB-03', 'Status data_consent sinkron otomatis pada kedaluwarsa izin dan pencabutan massal penghapusan data', async () => {
      // 1) Uji sinkronisasi kedaluwarsa pada permintaan yang sudah melewati expires_at
      const verUser = await repo.findUserByEmail('verifikasi@amanah.id');
      const mzUser = await repo.findUserByAccountCode('MZ-024');
      const shortLivedReq = await repo.submitAccessRequest({
        adminUser: verUser,
        targetUser: mzUser,
        requestedField: 'Kota domisili',
        purpose: 'Uji sinkronisasi kedaluwarsa DB-03',
        expiresLabel: 'Telah berakhir',
        expiresAtIso: new Date(Date.now() - 5000).toISOString(),
        createNew: true,
      });

      // Pemicu evaluasi kedaluwarsa
      await repo.listAccessRequests();
      const expiredConsents = await repo.listDataConsents();
      const matchedExpired = expiredConsents.find(
        (c) => c.request_id === shortLivedReq.request_id
      );
      assert.ok(matchedExpired);
      assert.strictEqual(matchedExpired.status, 'Kedaluwarsa');

      // 2) Uji sinkronisasi pencabutan massal saat Muzakki mengajukan penghapusan data
      await requestJson(baseUrl, '/api/privacy/delete-request', {
        method: 'POST',
        token: muzakkiToken,
      });
      const aks025Now = await repo.findAccessRequestByCode('AKS-025');
      const consent025Now = (await repo.listDataConsents()).find(
        (c) => c.request_id === aks025Now.request_id
      );
      assert.strictEqual(aks025Now.status, 'Dicabut');
      assert.strictEqual(consent025Now.status, 'Dicabut');
      assert.ok(consent025Now.revoked_at);
    });

    // QA-CFG-01: Tidak ada password database bawaan di source code & validasi wajib di mode postgres/production
    await check('QA-CFG-01', 'Kode konfigurasi tidak memuat password database bawaan dan mewajibkan variabel lingkungan rahasia', async () => {
      const configSource = fs.readFileSync(path.join(__dirname, '..', 'server', 'config.js'), 'utf8');
      const composeSource = fs.readFileSync(
        path.join(__dirname, '..', 'docker-compose.yml'),
        'utf8'
      );
      assert.ok(!configSource.includes('amanah_db_2026'));
      assert.ok(!configSource.includes('amanah_app_leastpriv_2026'));
      assert.ok(!composeSource.includes('amanah_db_2026'));
      assert.ok(!composeSource.includes('amanah_app_leastpriv_2026'));

      const savedUrl = process.env.DATABASE_URL;
      const savedPwd = process.env.POSTGRES_PASSWORD;
      const savedAppPwd = process.env.APP_DB_PASSWORD;
      const savedMode = process.env.DB_MODE;
      try {
        delete process.env.DATABASE_URL;
        delete process.env.POSTGRES_PASSWORD;
        delete process.env.APP_DB_PASSWORD;
        process.env.DB_MODE = 'postgres';
        assert.strictEqual(readConfig().HAS_PG_CREDENTIALS, false);
        assert.throws(() => validateStartupConfig());
      } finally {
        if (savedUrl !== undefined) process.env.DATABASE_URL = savedUrl;
        if (savedPwd !== undefined) process.env.POSTGRES_PASSWORD = savedPwd;
        if (savedAppPwd !== undefined) process.env.APP_DB_PASSWORD = savedAppPwd;
        if (savedMode !== undefined) process.env.DB_MODE = savedMode;
        else delete process.env.DB_MODE;
      }
    });

    // QA-DB-04: Akun database runtime aplikasi dilarang memiliki hak SUPERUSER dan BYPASSRLS
    await check('QA-DB-04', 'Akun database aplikasi wajib NOSUPERUSER & NOBYPASSRLS (ditolak jika rolsuper/rolbypassrls aktif)', async () => {
      // 1) Guard runtime menolak role dengan SUPERUSER atau BYPASSRLS
      assert.throws(() =>
        assertLeastPrivilegeRole({
          db_user: 'ziswaf_admin',
          rolsuper: true,
          rolbypassrls: true,
          rolcreatedb: true,
          rolcreaterole: true,
        })
      );
      assert.throws(() =>
        assertLeastPrivilegeRole({
          db_user: 'custom_rls_bypasser',
          rolsuper: false,
          rolbypassrls: true,
          rolcreatedb: false,
          rolcreaterole: false,
        })
      );
      // Role terbatas lulus validasi
      assert.doesNotThrow(() =>
        assertLeastPrivilegeRole({
          db_user: 'ziswaf_app',
          rolsuper: false,
          rolbypassrls: false,
          rolcreatedb: false,
          rolcreaterole: false,
        })
      );

      // 2) Startup config menolak jika APP_DB_USER / DATABASE_URL memakai akun superuser POSTGRES_USER
      const savedUrl = process.env.DATABASE_URL;
      const savedOwner = process.env.POSTGRES_USER;
      const savedOwnerPwd = process.env.POSTGRES_PASSWORD;
      const savedDb = process.env.POSTGRES_DB;
      try {
        process.env.POSTGRES_DB = 'ziswaf_amanah';
        process.env.POSTGRES_USER = 'ziswaf_admin';
        process.env.POSTGRES_PASSWORD = 'secret_owner_password';
        process.env.DATABASE_URL =
          'postgresql://ziswaf_admin:secret_owner_password@127.0.0.1:5432/ziswaf_amanah';
        assert.throws(() => validateStartupConfig());
      } finally {
        if (savedUrl !== undefined) process.env.DATABASE_URL = savedUrl;
        else delete process.env.DATABASE_URL;
        if (savedOwner !== undefined) process.env.POSTGRES_USER = savedOwner;
        else delete process.env.POSTGRES_USER;
        if (savedOwnerPwd !== undefined) process.env.POSTGRES_PASSWORD = savedOwnerPwd;
        else delete process.env.POSTGRES_PASSWORD;
        if (savedDb !== undefined) process.env.POSTGRES_DB = savedDb;
        else delete process.env.POSTGRES_DB;
      }

      // 3) Verifikasi skrip Docker init & koneksi aktif (bila PostgreSQL terhubung)
      const initScript = fs.readFileSync(
        path.join(__dirname, '..', 'database', 'init-app-user.sh'),
        'utf8'
      );
      assert.ok(initScript.includes('NOSUPERUSER'));
      assert.ok(initScript.includes('NOBYPASSRLS'));

      const liveStatus = getPostgresStatus();
      if (liveStatus.connected) {
        assert.strictEqual(liveStatus.role_security.rolsuper, false);
        assert.strictEqual(liveStatus.role_security.rolbypassrls, false);
        assert.strictEqual(liveStatus.role_security.least_privilege_verified, true);
      }
    });

    console.log('====================================================================');
    console.log(`SELURUH PENGUJIAN BERHASIL (${passed.length}/${passed.length} PASS: TC PROPOSAL + QA FIXES)`);
    console.log(`Engine Basis Data Uji: ${dbStatus.engine_label}`);
    console.log('====================================================================');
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
