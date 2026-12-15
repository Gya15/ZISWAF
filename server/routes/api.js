const { readConfig } = require('../config');
const repo = require('../db/repository');
const { hashPassword, verifyPassword, generateSessionToken } = require('../security/password');
const {
  checkLoginAllowed,
  recordLoginFailure,
  clearLoginFailures,
  resetLoginRateLimiter,
} = require('../security/rateLimiter');
const { requireRole, authenticateSession, ROLE_SHORT_LABELS } = require('../middleware/rbac');

const VALID_CATEGORIES = ['Zakat', 'Infak', 'Sedekah', 'Wakaf'];
const VALID_PAYMENT_METHODS = [
  'QRIS',
  'Transfer bank',
  'Virtual Account Syariah',
  'Dompet Digital',
];
const VALID_ATTRIBUTES = ['Nomor telepon', 'Alamat surel', 'Kota domisili', 'Nama lengkap'];
const VALID_ACCOUNT_STATUSES = ['ACTIVE', 'INACTIVE', 'SUSPENDED'];

function readJsonBody(req) {
  if (req.readableEnded && 'body' in req) {
    try {
      const preParsed = req.body;
      if (!preParsed) return Promise.resolve({});
      if (typeof preParsed === 'object' && !Buffer.isBuffer(preParsed)) {
        return Promise.resolve(preParsed);
      }
      const str = Buffer.isBuffer(preParsed) ? preParsed.toString('utf8') : String(preParsed);
      return Promise.resolve(str ? JSON.parse(str) : {});
    } catch {
      return Promise.reject(new Error('Format JSON tidak valid.'));
    }
  }

  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 512 * 1024) {
        reject(new Error('Ukuran payload melebihi batas maksimum.'));
      }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Format JSON tidak valid.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function parseNominalInput(input) {
  if (typeof input === 'number') return input;
  if (typeof input !== 'string') return NaN;
  const trimmed = input.trim();
  if (!trimmed) return NaN;
  if (trimmed.startsWith('-')) return -1;
  const digits = trimmed.replace(/[^0-9]/g, '');
  if (!digits) return NaN;
  return Number(digits);
}

async function handleApiRequest(req, res, pathname, searchParams) {
  const cfg = readConfig();
  const method = req.method.toUpperCase();

  try {
    // ------------------------------------------------------------------------
    // GET /api/auth/config — Informasi mode publik non-sensitif untuk UI login
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/auth/config') {
      return sendJson(res, 200, {
        ok: true,
        demo_mode_enabled: cfg.SHOW_DEMO_CREDENTIALS_CARD,
        reset_simulation_enabled: cfg.ENABLE_DEMO_MODE,
        passwordless_demo_login_enabled: cfg.ALLOW_PASSWORDLESS_DEMO_LOGIN,
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/demo/reset — SEC-01: Wajib mode pengembangan/demo AKTIF + login peran petugas berwenang
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/demo/reset') {
      if (!cfg.ENABLE_DEMO_MODE) {
        return sendJson(res, 403, {
          ok: false,
          error: 'Fitur reset simulasi dinonaktifkan pada lingkungan ini.',
        });
      }

      const guard = await requireRole(
        req,
        ['ADMIN_KEUANGAN', 'ADMIN_VERIFIKASI', 'AUDITOR_SYARIAH'],
        'DEMO-RESET'
      );
      if (!guard.ok) {
        return sendJson(res, guard.status, { ok: false, error: guard.error });
      }

      const actorId = guard.user.user_id;
      const actorRole = guard.user.role_id;
      const actorRoleLabel = ROLE_SHORT_LABELS[actorRole] || guard.user.role_label;

      await repo.resetSimulationData();
      resetLoginRateLimiter();

      await repo.insertAuditLog({
        actorId,
        actorRole,
        actorRoleLabel,
        objectRef: 'DEMO-RESET',
        action: 'Reset data simulasi dijalankan',
        dataType: 'SYSTEM_MAINTENANCE',
        decision: 'DIJALANKAN',
        resultCode: 'RESET_OK',
      });

      return sendJson(res, 200, {
        ok: true,
        message: 'Data simulasi berhasil dikembalikan ke kondisi awal oleh petugas berwenang.',
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/auth/register (FR-01)
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/auth/register') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');

      if (!email || !email.includes('@') || password.length < 6) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Alamat surel harus valid dan kata sandi minimal 6 karakter.',
        });
      }
      if (body.private_key || body.privateKey) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Pelanggaran NFR-02: Private key dilarang dikirim ke server.',
        });
      }

      const user = await repo.createMuzakkiAccount({
        email,
        passwordHash: hashPassword(password),
        publicKey: body.public_key || null,
        encryptedProfile: body.encrypted_profile || null,
      });

      await repo.insertAuditLog({
        actorId: user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: user.user_id,
        objectRef: user.account_code,
        action: 'Akun Muzakki terdaftar',
        dataType: 'ACCOUNT',
        decision: 'TERCATAT',
        resultCode: 'CREATED',
      });

      return sendJson(res, 201, {
        ok: true,
        account_code: user.account_code,
        role_id: user.role_id,
        message: 'Akun contoh Muzakki berhasil dibuat. Silakan masuk untuk melanjutkan.',
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/auth/login (FR-01, FR-02, TC-01, AUTH-01, AUTH-02, AUTH-03)
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const emailInput = String(body.email || '').trim().toLowerCase();
      const rateKey = emailInput || String(body.demoRole || 'anonymous').toLowerCase();

      // AUTH-03: Pemeriksaan pembatasan percobaan login (brute-force rate limit)
      const limitCheck = checkLoginAllowed(req, rateKey);
      if (!limitCheck.allowed) {
        await repo.insertAuditLog({
          actorRole: 'ANONYMOUS',
          actorRoleLabel: 'Anonim',
          objectRef: 'AUTH-RATELIMIT',
          action: 'Percobaan login dibatasi',
          dataType: 'AUTH_SESSION',
          decision: 'DITOLAK',
          resultCode: 'RATE_LIMITED_429',
        });
        return sendJson(
          res,
          429,
          {
            ok: false,
            retry_after_seconds: limitCheck.retryAfterSeconds,
            error: `Terlalu banyak percobaan masuk gagal. Silakan tunggu ${limitCheck.retryAfterSeconds} detik sebelum mencoba kembali.`,
          },
          { 'Retry-After': String(limitCheck.retryAfterSeconds) }
        );
      }

      if (body.simulateFailure) {
        recordLoginFailure(req, rateKey);
        await repo.insertAuditLog({
          actorRole: 'ANONYMOUS',
          actorRoleLabel: 'Anonim',
          objectRef: 'AUTH-LOGIN',
          action: 'Gagal autentikasi masuk',
          dataType: 'AUTH_SESSION',
          decision: 'DITOLAK',
          resultCode: 'INVALID_CREDENTIALS',
        });
        return sendJson(res, 401, {
          ok: false,
          error: 'Surel atau kata sandi tidak sesuai. Coba lagi dengan akun contoh.',
        });
      }

      // AUTH-01: Tolak login tanpa kata sandi (demoRole) kecuali diaktifkan eksplisit untuk lingkungan pengujian khusus
      if (body.demoRole) {
        if (!cfg.ALLOW_PASSWORDLESS_DEMO_LOGIN) {
          await repo.insertAuditLog({
            actorRole: 'ANONYMOUS',
            actorRoleLabel: 'Anonim',
            objectRef: 'AUTH-DEMOROLE',
            action: 'Login tanpa kata sandi ditolak',
            dataType: 'AUTH_SESSION',
            decision: 'DITOLAK',
            resultCode: 'DEMO_LOGIN_DISABLED',
          });
          return sendJson(res, 403, {
            ok: false,
            error: 'Login cepat tanpa kata sandi dinonaktifkan. Silakan masuk menggunakan alamat surel dan kata sandi akun.',
          });
        }
      }

      let user = null;
      if (body.demoRole && cfg.ALLOW_PASSWORDLESS_DEMO_LOGIN) {
        const roleMap = {
          MUZAKKI: 'muzakki@contoh.id',
          ADMIN_KEUANGAN: 'keuangan@amanah.id',
          ADMIN_VERIFIKASI: 'verifikasi@amanah.id',
          AUDITOR_SYARIAH: 'auditor@amanah.id',
        };
        const targetEmail = roleMap[body.demoRole];
        if (targetEmail) {
          user = await repo.findUserByEmail(targetEmail);
        }
      } else {
        const password = String(body.password || '');
        const candidate = emailInput ? await repo.findUserByEmail(emailInput) : null;
        if (candidate && verifyPassword(password, candidate.password_hash)) {
          user = candidate;
        }
      }

      if (!user) {
        recordLoginFailure(req, rateKey);
        await repo.insertAuditLog({
          actorRole: 'ANONYMOUS',
          actorRoleLabel: 'Anonim',
          objectRef: 'AUTH-LOGIN',
          action: 'Gagal autentikasi masuk',
          dataType: 'AUTH_SESSION',
          decision: 'DITOLAK',
          resultCode: 'INVALID_CREDENTIALS',
        });
        return sendJson(res, 401, {
          ok: false,
          error: 'Surel atau kata sandi tidak sesuai. Coba lagi dengan akun contoh.',
        });
      }

      // AUTH-02: Periksa status keaktifan akun sebelum membuat sesi
      if (user.account_status !== 'ACTIVE') {
        await repo.insertAuditLog({
          actorId: user.user_id,
          actorRole: user.role_id,
          actorRoleLabel: ROLE_SHORT_LABELS[user.role_id] || user.role_label,
          targetUserId: user.user_id,
          objectRef: user.account_code,
          action: 'Login akun nonaktif ditolak',
          dataType: 'AUTH_SESSION',
          decision: 'DITOLAK',
          resultCode: 'ACCOUNT_INACTIVE',
        });
        return sendJson(res, 403, {
          ok: false,
          error: 'Akun Anda sedang tidak aktif atau telah dinonaktifkan.',
        });
      }

      clearLoginFailures(req, rateKey);

      const token = generateSessionToken();
      await repo.createSession(token, user, cfg.SESSION_TTL_MS);

      return sendJson(res, 200, {
        ok: true,
        token,
        user: {
          user_id: user.user_id,
          account_code: user.account_code,
          role_id: user.role_id,
          role_label: user.role_label,
          account_status: user.account_status,
          has_public_key: Boolean(user.public_key),
        },
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/auth/logout
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/auth/logout') {
      const auth = await authenticateSession(req);
      if (auth) {
        await repo.deleteSession(auth.token);
      }
      return sendJson(res, 200, { ok: true });
    }

    // ------------------------------------------------------------------------
    // GET /api/auth/me
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/auth/me') {
      const auth = await authenticateSession(req);
      if (!auth) {
        return sendJson(res, 401, { ok: false, error: 'Sesi tidak ditemukan atau akun tidak aktif.' });
      }
      return sendJson(res, 200, {
        ok: true,
        user: {
          user_id: auth.user.user_id,
          account_code: auth.user.account_code,
          role_id: auth.user.role_id,
          role_label: auth.user.role_label,
          account_status: auth.user.account_status,
          has_public_key: Boolean(auth.user.public_key),
        },
      });
    }

    // ------------------------------------------------------------------------
    // PATCH /api/users/:code/status — Pengelolaan status akun administratif (FR-25, AUTH-02)
    // ------------------------------------------------------------------------
    const statusMatch = pathname.match(/^\/api\/users\/([^/]+)\/status$/);
    if (method === 'PATCH' && statusMatch) {
      const guard = await requireRole(req, ['ADMIN_VERIFIKASI'], 'ACCOUNT-STATUS');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const targetCode = decodeURIComponent(statusMatch[1]).toUpperCase();
      const body = await readJsonBody(req);
      const nextStatus = String(body.account_status || '').trim().toUpperCase();

      if (!VALID_ACCOUNT_STATUSES.includes(nextStatus)) {
        return sendJson(res, 400, {
          ok: false,
          error: `Status akun harus salah satu dari: ${VALID_ACCOUNT_STATUSES.join(', ')}.`,
        });
      }

      const targetUser = await repo.findUserByAccountCode(targetCode);
      if (!targetUser || targetUser.role_id !== 'MUZAKKI') {
        return sendJson(res, 404, { ok: false, error: 'Kode akun Muzakki tidak ditemukan.' });
      }

      const updated = await repo.updateUserAccountStatus(targetCode, nextStatus);

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: guard.user.role_id,
        actorRoleLabel: 'Verifikasi',
        targetUserId: updated.user_id,
        objectRef: updated.account_code,
        action: `Status akun diubah ke ${nextStatus}`,
        dataType: 'ACCOUNT_STATUS',
        decision: nextStatus,
        resultCode: 'STATUS_UPDATED',
      });

      return sendJson(res, 200, {
        ok: true,
        account_code: updated.account_code,
        account_status: updated.account_status,
      });
    }

    // ------------------------------------------------------------------------
    // PUT /api/users/public-key (NFR-02)
    // ------------------------------------------------------------------------
    if (method === 'PUT' && pathname === '/api/users/public-key') {
      const guard = await requireRole(req, ['MUZAKKI', 'ADMIN_VERIFIKASI'], 'KEY-REGISTRY');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const body = await readJsonBody(req);
      if (body.private_key || body.privateKey) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Pelanggaran NFR-02: Private key tidak boleh dikirim ke server.',
        });
      }
      if (!body.public_key || typeof body.public_key !== 'string') {
        return sendJson(res, 400, { ok: false, error: 'Public key wajib disertakan.' });
      }

      await repo.updateUserPublicKey(guard.user.user_id, body.public_key);
      return sendJson(res, 200, {
        ok: true,
        account_code: guard.user.account_code,
        has_public_key: true,
      });
    }

    // ------------------------------------------------------------------------
    // GET /api/users/verifier-public-key
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/users/verifier-public-key') {
      const guard = await requireRole(req, ['MUZAKKI'], 'KEY-VERIFIER');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const verifier = await repo.getVerifierInfo();
      return sendJson(res, 200, {
        ok: true,
        verifier_account_code: verifier ? verifier.account_code : 'ADM-VER-01',
        public_key: verifier ? verifier.public_key : null,
      });
    }

    // ------------------------------------------------------------------------
    // GET & PUT /api/profile/encrypted (FR-05, FR-10..12, TC-08, AUD-01)
    // ------------------------------------------------------------------------
    if (pathname === '/api/profile/encrypted' && (method === 'GET' || method === 'PUT')) {
      const guard = await requireRole(req, ['MUZAKKI'], 'PERSONAL-INFO');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      if (method === 'GET') {
        const record = await repo.getPersonalInfoByUserId(guard.user.user_id);
        return sendJson(res, 200, {
          ok: true,
          account_code: guard.user.account_code,
          personal_info: record || null,
        });
      }

      const body = await readJsonBody(req);
      const forbiddenPlain = [
        'nama',
        'name',
        'nik',
        'telepon',
        'phone',
        'alamat',
        'kota',
        'private_key',
        'privateKey',
      ];
      for (const k of forbiddenPlain) {
        if (k in body) {
          return sendJson(res, 400, {
            ok: false,
            error: `Pelanggaran Zero-Knowledge (TC-08): Atribut plaintext '${k}' ditolak oleh server. Enkripsi di sisi klien terlebih dahulu.`,
          });
        }
      }

      if (!body.encrypted_payload || !body.nonce || !body.auth_tag || !body.encrypted_session_key) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Paket kriptografi tidak lengkap (wajib memuat encrypted_payload, nonce, auth_tag, encrypted_session_key).',
        });
      }

      // AUD-01: Kendali penuh pencatatan audit oleh server (tidak dapat dilewati dari parameter klien seperti silentBootstrap)
      const previousRecord = await repo.getPersonalInfoByUserId(guard.user.user_id);
      const wasInitialBootstrap = Boolean(previousRecord && previousRecord.is_bootstrap_synthetic);
      const record = await repo.upsertPersonalInfo(guard.user.user_id, body);

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: guard.user.user_id,
        objectRef: guard.user.account_code,
        action: wasInitialBootstrap
          ? 'Kunci profil terenkripsi diinisialisasi'
          : 'Profil terenkripsi diperbarui',
        dataType: 'CIPHERTEXT_PROFILE',
        decision: 'TERSIMPAN',
        resultCode: 'OK',
      });

      return sendJson(res, 200, { ok: true, personal_info: record });
    }

    // ------------------------------------------------------------------------
    // GET & POST /api/transactions (FR-06..09, FR-19, FR-23, TC-03, TC-12)
    // ------------------------------------------------------------------------
    if (pathname === '/api/transactions' && (method === 'GET' || method === 'POST')) {
      if (method === 'GET') {
        const guard = await requireRole(req, ['MUZAKKI', 'ADMIN_KEUANGAN'], 'TRX-LIST');
        if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

        const categoryFilter = searchParams.get('category') || '';
        const statusFilter = searchParams.get('status') || '';
        const refFilter = (searchParams.get('ref') || '').trim().toUpperCase();

        const allRows = await repo.getAllTransactionsRaw();

        if (guard.user.role_id === 'MUZAKKI') {
          const ownTrx = allRows
            .filter(
              (t) =>
                t.user_id === guard.user.user_id &&
                (t.include_in_muzakki_initial || t.created_via_simulation)
            )
            .filter((t) => (!categoryFilter || t.category === categoryFilter))
            .filter((t) => (!statusFilter || t.muzakki_status === statusFilter))
            .filter((t) => (!refFilter || t.reference_code.toUpperCase().includes(refFilter)))
            .map((t) => ({
              reference_code: t.reference_code,
              category: t.category,
              amount: t.amount,
              payment_method: t.payment_method,
              display_date_short: t.display_date_short,
              display_date_full: t.display_date_full,
              status: t.muzakki_status || 'Berhasil',
            }));

          const composition = { Zakat: 0, Infak: 0, Sedekah: 0, Wakaf: 0 };
          let totalOwn = 0;
          for (const t of ownTrx) {
            composition[t.category] = (composition[t.category] || 0) + t.amount;
            totalOwn += t.amount;
          }

          return sendJson(res, 200, {
            ok: true,
            total_amount: totalOwn,
            total_count: ownTrx.length,
            composition,
            transactions: ownTrx,
          });
        }

        const financeList = allRows
          .filter((t) => !['TRX-0033', 'TRX-0027'].includes(t.reference_code) || refFilter)
          .filter((t) => (!categoryFilter || t.category === categoryFilter))
          .filter((t) => (!statusFilter || t.status === statusFilter))
          .filter((t) => (!refFilter || t.reference_code.toUpperCase().includes(refFilter)))
          .map((t) => ({
            reference_code: t.reference_code,
            account_code: t.account_code,
            category: t.category,
            amount: t.amount,
            display_date_short: t.display_date_short,
            display_date_full: t.display_date_full,
            status: t.status,
          }));

        return sendJson(res, 200, {
          ok: true,
          aggregates: await repo.computeAggregatesFromRows(allRows),
          transactions: financeList,
        });
      }

      const guard = await requireRole(req, ['ADMIN_KEUANGAN'], 'TRX-CREATE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const body = await readJsonBody(req);
      if (body.simulateFailure) {
        await repo.insertAuditLog({
          actorId: guard.user.user_id,
          actorRole: 'ADMIN_KEUANGAN',
          actorRoleLabel: 'Keuangan',
          objectRef: 'TRX-SIM-FAIL',
          action: 'Simulasi gagal simpan transaksi',
          dataType: 'TRANSACTION',
          decision: 'GAGAL',
          resultCode: 'SIMULATED_ERROR',
        });
        return sendJson(res, 422, {
          ok: false,
          error: 'Penyimpanan gagal dalam simulasi. Data transaksi belum ditambahkan. Coba lagi dengan data contoh.',
        });
      }

      const category = String(body.category || '').trim();
      const amount = parseNominalInput(body.amount);
      const accountCode = String(body.account_code || 'MZ-024').trim().toUpperCase();
      const dateLabel = String(body.date_label || '08 Desember 2026').trim();

      if (!VALID_CATEGORIES.includes(category)) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Kategori ZISWAF tidak valid. Pilih Zakat, Infak, Sedekah, atau Wakaf.',
        });
      }
      if (!Number.isFinite(amount) || amount <= 0) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Nominal transaksi harus berupa angka positif lebih dari Rp 0.',
        });
      }
      if (!accountCode.startsWith('MZ-')) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Kode akun Muzakki harus menggunakan pengenal pseudonim (mis. MZ-024).',
        });
      }

      const targetUser =
        (await repo.findUserByAccountCode(accountCode)) ||
        (await repo.findUserByAccountCode('MZ-024'));

      const { transaction: newTrx, aggregates } = await repo.insertTransaction({
        targetUser,
        accountCode,
        category,
        amount,
        dateLabel,
      });

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'ADMIN_KEUANGAN',
        actorRoleLabel: 'Keuangan',
        targetUserId: targetUser.user_id,
        objectRef: newTrx.reference_code,
        action: 'Transaksi dicatat',
        dataType: 'TRANSACTION',
        decision: 'TERCATAT',
        resultCode: 'CREATED',
      });

      return sendJson(res, 201, {
        ok: true,
        transaction: {
          reference_code: newTrx.reference_code,
          account_code: newTrx.account_code,
          category: newTrx.category,
          amount: newTrx.amount,
          display_date_short: newTrx.display_date_short,
          status: newTrx.status,
        },
        aggregates,
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/muzakki/contributions — Kontribusi ZISWAF mandiri oleh Muzakki
    // Mengikat transaksi langsung ke akun sesi Muzakki sendiri (tanpa impersonasi akun lain)
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/muzakki/contributions') {
      const guard = await requireRole(req, ['MUZAKKI'], 'MUZAKKI-CONTRIBUTE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const body = await readJsonBody(req);
      const category = String(body.category || '').trim();
      const amount = parseNominalInput(body.amount);
      const paymentMethod = String(body.payment_method || 'QRIS').trim();

      if (!VALID_CATEGORIES.includes(category)) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Kategori ZISWAF tidak valid. Pilih Zakat, Infak, Sedekah, atau Wakaf.',
        });
      }
      if (!Number.isFinite(amount) || amount <= 0) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Nominal kontribusi harus berupa angka positif lebih dari Rp 0.',
        });
      }
      if (!VALID_PAYMENT_METHODS.includes(paymentMethod)) {
        return sendJson(res, 400, {
          ok: false,
          error: `Metode pembayaran harus salah satu dari: ${VALID_PAYMENT_METHODS.join(', ')}.`,
        });
      }

      const { transaction: newTrx } = await repo.insertTransaction({
        targetUser: guard.user,
        accountCode: guard.user.account_code,
        category,
        amount,
        paymentMethod,
      });

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: guard.user.user_id,
        objectRef: newTrx.reference_code,
        action: 'Kontribusi ZISWAF mandiri ditunaikan',
        dataType: 'TRANSACTION',
        decision: 'TERCATAT',
        resultCode: 'CREATED',
      });

      return sendJson(res, 201, {
        ok: true,
        transaction: {
          reference_code: newTrx.reference_code,
          account_code: newTrx.account_code,
          category: newTrx.category,
          amount: newTrx.amount,
          payment_method: newTrx.payment_method,
          display_date_short: newTrx.display_date_short,
          display_date_full: newTrx.display_date_full,
          status: newTrx.muzakki_status || 'Berhasil',
        },
      });
    }

    // ------------------------------------------------------------------------
    // PATCH /api/transactions/:code
    // ------------------------------------------------------------------------
    if (method === 'PATCH' && pathname.startsWith('/api/transactions/')) {
      const guard = await requireRole(req, ['ADMIN_KEUANGAN'], 'TRX-UPDATE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const refCode = decodeURIComponent(pathname.slice('/api/transactions/'.length)).toUpperCase();
      const body = await readJsonBody(req);
      const updates = {};

      if (body.amount !== undefined) {
        const parsed = parseNominalInput(body.amount);
        if (!Number.isFinite(parsed) || parsed <= 0) {
          return sendJson(res, 400, {
            ok: false,
            error: 'Nominal pembaruan harus berupa angka positif lebih dari Rp 0.',
          });
        }
        updates.amount = parsed;
      }
      if (body.category !== undefined) {
        if (!VALID_CATEGORIES.includes(body.category)) {
          return sendJson(res, 400, { ok: false, error: 'Kategori dana tidak valid.' });
        }
        updates.category = body.category;
      }
      if (body.status !== undefined) {
        if (!['Tercatat', 'Perlu ditinjau'].includes(body.status)) {
          return sendJson(res, 400, { ok: false, error: 'Status transaksi tidak valid.' });
        }
        updates.status = body.status;
      }

      const result = await repo.updateTransactionByCode(refCode, updates);
      if (!result) {
        return sendJson(res, 404, { ok: false, error: 'Referensi transaksi tidak ditemukan.' });
      }

      const { transaction: trx, aggregates } = result;
      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'ADMIN_KEUANGAN',
        actorRoleLabel: 'Keuangan',
        targetUserId: trx.user_id,
        objectRef: trx.reference_code,
        action: body.status === 'Perlu ditinjau' ? 'Transaksi ditandai tinjau' : 'Transaksi diperbarui',
        dataType: 'TRANSACTION',
        decision: trx.status.toUpperCase(),
        resultCode: 'UPDATED',
      });

      return sendJson(res, 200, {
        ok: true,
        transaction: {
          reference_code: trx.reference_code,
          account_code: trx.account_code,
          category: trx.category,
          amount: trx.amount,
          display_date_short: trx.display_date_short,
          status: trx.status,
        },
        aggregates,
      });
    }

    // ------------------------------------------------------------------------
    // GET /api/muzakki/masked
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/muzakki/masked') {
      const guard = await requireRole(req, ['ADMIN_VERIFIKASI'], 'MUZAKKI-MASKED');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const accounts = await repo.listMaskedMuzakkiAccounts();
      return sendJson(res, 200, { ok: true, accounts });
    }

    // ------------------------------------------------------------------------
    // GET & POST /api/access-requests (FR-13, TC-04)
    // ------------------------------------------------------------------------
    if (pathname === '/api/access-requests' && (method === 'GET' || method === 'POST')) {
      if (method === 'GET') {
        const guard = await requireRole(
          req,
          ['MUZAKKI', 'ADMIN_VERIFIKASI', 'AUDITOR_SYARIAH'],
          'AKS-LIST'
        );
        if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

        const list = await repo.listAccessRequests(
          guard.user.role_id === 'MUZAKKI' ? guard.user.user_id : null
        );

        const sanitized = list.map((r) => ({
          request_code: r.request_code,
          account_code: r.account_code,
          admin_role_label: r.admin_role_label,
          requester_short: r.requester_short,
          requested_fields: r.requested_fields,
          purpose: r.purpose,
          status: r.status,
          expires_at: r.expires_at,
          display_expires_short: r.display_expires_short,
          display_expires_full: r.display_expires_full,
          has_relayed_ciphertext: Boolean(r.relayed_ciphertext),
        }));

        return sendJson(res, 200, { ok: true, requests: sanitized });
      }

      const guard = await requireRole(req, ['ADMIN_VERIFIKASI'], 'AKS-CREATE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const body = await readJsonBody(req);
      const accountCode = String(body.account_code || '').trim().toUpperCase();
      const requestedField = String(body.requested_fields || '').trim();
      const purpose = String(body.purpose || '').trim();

      if (!accountCode || !requestedField || !purpose) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Kode akun, atribut spesifik yang diminta, dan tujuan verifikasi wajib diisi (Anti-Tajassus / TC-04).',
        });
      }
      if (!VALID_ATTRIBUTES.includes(requestedField)) {
        return sendJson(res, 400, {
          ok: false,
          error: `Atribut '${requestedField}' tidak termasuk cakupan minimisasi data. Pilih satu atribut: ${VALID_ATTRIBUTES.join(', ')}.`,
        });
      }

      const targetUser = await repo.findUserByAccountCode(accountCode);
      if (!targetUser || targetUser.role_id !== 'MUZAKKI') {
        return sendJson(res, 404, { ok: false, error: 'Kode akun Muzakki tidak ditemukan.' });
      }

      const targetReq = await repo.submitAccessRequest({
        adminUser: guard.user,
        targetUser,
        requestedField,
        purpose,
        expiresLabel: String(body.expires_label || '15 Des 2026 · 17.00 WIB'),
        durationDays: body.duration_days,
        reuseDemoCase: body.reuseDemoCase,
        createNew: body.createNew,
      });

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'ADMIN_VERIFIKASI',
        actorRoleLabel: 'Verifikasi',
        targetUserId: targetUser.user_id,
        requestId: targetReq.request_id,
        objectRef: targetReq.request_code,
        action: 'Permintaan akses diajukan',
        dataType: 'ACCESS_REQUEST',
        purpose,
        decision: 'MENUNGGU',
        resultCode: 'SUBMITTED',
      });

      return sendJson(res, 201, {
        ok: true,
        request: {
          request_code: targetReq.request_code,
          account_code: targetReq.account_code,
          requested_fields: targetReq.requested_fields,
          purpose: targetReq.purpose,
          status: targetReq.status,
          display_expires_short: targetReq.display_expires_short,
          display_expires_full: targetReq.display_expires_full,
        },
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/access-requests/:code/decide (FR-14, TC-05, TC-06)
    // ------------------------------------------------------------------------
    const decideMatch = pathname.match(/^\/api\/access-requests\/([^/]+)\/decide$/);
    if (method === 'POST' && decideMatch) {
      const guard = await requireRole(req, ['MUZAKKI'], 'AKS-DECIDE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const reqCode = decodeURIComponent(decideMatch[1]).toUpperCase();
      const reqItem = await repo.findAccessRequestByCode(reqCode);
      if (!reqItem || reqItem.user_id !== guard.user.user_id) {
        return sendJson(res, 404, { ok: false, error: 'Permintaan akses tidak ditemukan pada akun Anda.' });
      }
      if (reqItem.status !== 'Menunggu') {
        return sendJson(res, 409, {
          ok: false,
          error: `Hanya permintaan berstatus Menunggu yang dapat diputuskan (status saat ini: ${reqItem.status}).`,
        });
      }

      const body = await readJsonBody(req);
      const decision = String(body.decision || '').trim();
      if (!['Disetujui', 'Ditolak'].includes(decision)) {
        return sendJson(res, 400, { ok: false, error: 'Keputusan harus Disetujui atau Ditolak.' });
      }
      if (body.plaintext_value !== undefined) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Pelanggaran Zero-Knowledge: Server menolak nilai atribut plaintext. Kirim paket ciphertext terenkripsi untuk Admin Verifikasi.',
        });
      }
      if (
        decision === 'Disetujui' &&
        (!body.relayed_envelope || !body.relayed_envelope.ciphertext || !body.relayed_envelope.nonce)
      ) {
        return sendJson(res, 400, {
          ok: false,
          error: 'Persetujuan akses memerlukan paket ciphertext atribut yang dienkripsi di perangkat Muzakki.',
        });
      }

      const updated = await repo.saveAccessDecision({
        reqItem,
        userId: guard.user.user_id,
        decision,
        relayedEnvelope: body.relayed_envelope,
      });

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: guard.user.user_id,
        requestId: reqItem.request_id,
        objectRef: reqItem.request_code,
        action: decision === 'Disetujui' ? 'Persetujuan dicatat' : 'Permintaan akses ditolak',
        dataType: 'CONSENT_DECISION',
        purpose: reqItem.purpose,
        decision: decision.toUpperCase(),
        resultCode: 'OK',
      });

      return sendJson(res, 200, {
        ok: true,
        request_code: updated.request_code,
        status: updated.status,
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/access-requests/:code/revoke (FR-15, TC-07, DB-02)
    // ------------------------------------------------------------------------
    const revokeMatch = pathname.match(/^\/api\/access-requests\/([^/]+)\/revoke$/);
    if (method === 'POST' && revokeMatch) {
      const guard = await requireRole(req, ['MUZAKKI'], 'AKS-REVOKE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const reqCode = decodeURIComponent(revokeMatch[1]).toUpperCase();
      const reqItem = await repo.findAccessRequestByCode(reqCode);
      if (!reqItem || reqItem.user_id !== guard.user.user_id) {
        return sendJson(res, 404, { ok: false, error: 'Permintaan akses tidak ditemukan.' });
      }
      if (reqItem.status !== 'Disetujui') {
        return sendJson(res, 409, {
          ok: false,
          current_status: reqItem.status,
          error: `Pencabutan hanya berlaku jika status izin saat ini Disetujui (status saat ini: ${reqItem.status}).`,
        });
      }

      const updated = await repo.revokeActiveConsent(reqItem);

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: guard.user.user_id,
        requestId: reqItem.request_id,
        objectRef: reqItem.request_code,
        action: 'Persetujuan akses dicabut',
        dataType: 'CONSENT_REVOCATION',
        purpose: reqItem.purpose,
        decision: 'DICABUT',
        resultCode: 'REVOKED',
      });

      return sendJson(res, 200, {
        ok: true,
        request_code: updated.request_code,
        status: updated.status,
      });
    }

    // ------------------------------------------------------------------------
    // GET /api/access-requests/:code/attribute (FR-16, TC-06, TC-07)
    // ------------------------------------------------------------------------
    const attrMatch = pathname.match(/^\/api\/access-requests\/([^/]+)\/attribute$/);
    if (method === 'GET' && attrMatch) {
      const guard = await requireRole(req, ['ADMIN_VERIFIKASI'], 'AKS-OPEN-ATTR');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const reqCode = decodeURIComponent(attrMatch[1]).toUpperCase();
      const reqItem = await repo.findAccessRequestByCode(reqCode);
      if (!reqItem) {
        return sendJson(res, 404, { ok: false, error: 'Permintaan akses tidak ditemukan.' });
      }

      if (reqItem.status !== 'Disetujui' || !reqItem.relayed_ciphertext) {
        await repo.insertAuditLog({
          actorId: guard.user.user_id,
          actorRole: 'ADMIN_VERIFIKASI',
          actorRoleLabel: 'Verifikasi',
          targetUserId: reqItem.user_id,
          requestId: reqItem.request_id,
          objectRef: reqItem.request_code,
          action: 'Akses atribut terkunci ditolak',
          dataType: 'ATTRIBUTE_RELAY',
          purpose: reqItem.purpose,
          decision: 'DITOLAK',
          resultCode: `LOCKED_${reqItem.status.toUpperCase()}`,
        });

        return sendJson(res, 403, {
          ok: false,
          locked: true,
          current_status: reqItem.status,
          error: 'Akses hanya tersedia dengan persetujuan aktif.',
        });
      }

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'ADMIN_VERIFIKASI',
        actorRoleLabel: 'Verifikasi',
        targetUserId: reqItem.user_id,
        requestId: reqItem.request_id,
        objectRef: reqItem.request_code,
        action: 'Ciphertext atribut diteruskan',
        dataType: 'ATTRIBUTE_RELAY',
        purpose: reqItem.purpose,
        decision: 'DIIZINKAN',
        resultCode: 'RELAYED',
      });

      return sendJson(res, 200, {
        ok: true,
        request_code: reqItem.request_code,
        account_code: reqItem.account_code,
        requested_fields: reqItem.requested_fields,
        purpose: reqItem.purpose,
        display_expires_full: reqItem.display_expires_full,
        relayed_envelope: {
          ciphertext: reqItem.relayed_ciphertext,
          nonce: reqItem.relayed_nonce,
          auth_tag: reqItem.relayed_auth_tag,
          wrapped_key: reqItem.relayed_wrapped_key,
          mode: reqItem.relayed_mode,
        },
      });
    }

    // ------------------------------------------------------------------------
    // GET /api/privacy/status
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/privacy/status') {
      const guard = await requireRole(req, ['MUZAKKI'], 'PRIVACY-STATUS');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const { latestDelete, latestExport } = await repo.getPrivacyStatusForUser(guard.user.user_id);
      return sendJson(res, 200, {
        ok: true,
        deletion_status: latestDelete ? latestDelete.status : 'Belum diajukan',
        deletion_retention_note: latestDelete ? latestDelete.retention_note : null,
        export_status: latestExport ? latestExport.status : 'Siap ditinjau',
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/privacy/export (FR-20, TC-10)
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/privacy/export') {
      const guard = await requireRole(req, ['MUZAKKI'], 'DATA-EXPORT');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const ownCipher = await repo.getPersonalInfoByUserId(guard.user.user_id);
      const allTrx = await repo.getAllTransactionsRaw();
      const ownTrx = allTrx
        .filter(
          (t) =>
            t.user_id === guard.user.user_id &&
            (t.include_in_muzakki_initial || t.created_via_simulation)
        )
        .map((t) => ({
          reference_code: t.reference_code,
          category: t.category,
          amount: t.amount,
          display_date_short: t.display_date_short,
          status: t.muzakki_status || 'Berhasil',
        }));
      const ownReqs = (await repo.listAccessRequests(guard.user.user_id)).map((r) => ({
        request_code: r.request_code,
        requested_fields: r.requested_fields,
        purpose: r.purpose,
        status: r.status,
      }));

      const exportReq = await repo.createDataRequestRecord({
        userId: guard.user.user_id,
        requestType: 'EXPORT',
        status: 'Disiapkan di perangkat',
        processedAt: new Date().toISOString(),
        retentionNote: 'Dekripsi dilakukan secara lokal pada perangkat Muzakki.',
      });

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: guard.user.user_id,
        objectRef: exportReq.request_ref,
        action: 'Paket ekspor data disiapkan',
        dataType: 'DATA_EXPORT',
        decision: 'DIIZINKAN',
        resultCode: 'OK',
      });

      return sendJson(res, 200, {
        ok: true,
        export_package: {
          account_code: guard.user.account_code,
          generated_at: exportReq.processed_at,
          encrypted_personal_info: ownCipher,
          transactions: ownTrx,
          consent_history: ownReqs,
        },
      });
    }

    // ------------------------------------------------------------------------
    // POST /api/privacy/delete-request (FR-21..22, TC-11, DB-03)
    // ------------------------------------------------------------------------
    if (method === 'POST' && pathname === '/api/privacy/delete-request') {
      const guard = await requireRole(req, ['MUZAKKI'], 'DATA-DELETE');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      await repo.revokeAllUserActiveAccess(guard.user.user_id);

      const retentionNote = `Permintaan penghapusan ditinjau & izin akses aktif dinonaktifkan. Salinan backup mengikuti siklus retensi ${cfg.BACKUP_RETENTION_DAYS} hari sebelum terhapus permanen.`;

      const delReq = await repo.createDataRequestRecord({
        userId: guard.user.user_id,
        requestType: 'DELETE',
        status: 'Diajukan · Menunggu retensi',
        processedAt: null,
        retentionNote,
      });

      await repo.insertAuditLog({
        actorId: guard.user.user_id,
        actorRole: 'MUZAKKI',
        actorRoleLabel: 'Muzakki',
        targetUserId: guard.user.user_id,
        objectRef: delReq.request_ref,
        action: 'Penghapusan data diajukan',
        dataType: 'DATA_DELETION',
        decision: 'DIAJUKAN',
        resultCode: 'RETENTION_QUEUED',
      });

      return sendJson(res, 201, {
        ok: true,
        deletion_status: delReq.status,
        retention_note: delReq.retention_note,
      });
    }

    // ------------------------------------------------------------------------
    // GET /api/audit/overview (FR-17..18, TC-09)
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/audit/overview') {
      const guard = await requireRole(req, ['AUDITOR_SYARIAH'], 'AUDIT-OVERVIEW');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const allReqs = await repo.listAccessRequests(null);
      const aks025 = allReqs.find((r) => r.request_code === 'AKS-025');
      const latestDelete = await repo.getLatestDeletionGlobal();
      const rawLogs = await repo.listAuditLogs();

      const logs = rawLogs.map((l) => ({
        event_code: l.event_code,
        action: l.action,
        display_ref: l.display_ref,
        display_time: l.display_time,
        actor_role: l.actor_role,
        object_ref: l.object_ref,
        data_type: l.data_type,
        decision: l.decision,
        result_code: l.result_code,
      }));

      const accessHistory = allReqs.map((r) => ({
        request_code: r.request_code,
        requester_short: r.requester_short,
        requested_fields: r.requested_fields,
        status: r.status,
        display_expires_short: r.display_expires_short,
      }));

      return sendJson(res, 200, {
        ok: true,
        aks025_status: aks025 ? aks025.status : 'Menunggu',
        log_count: logs.length,
        control_count: 3,
        logs,
        access_history: accessHistory,
        compliance: {
          consent_before_access: aks025 ? aks025.status : 'Menunggu',
          consent_expiry: 'Tercatat',
          deletion_on_request: latestDelete ? latestDelete.status : 'Belum diajukan',
        },
      });
    }

    // ------------------------------------------------------------------------
    // GET /api/crypto/inspect — SEC-02: Dibatasi hanya untuk peran berwenang (MUZAKKI milik sendiri & AUDITOR_SYARIAH)
    // ------------------------------------------------------------------------
    if (method === 'GET' && pathname === '/api/crypto/inspect') {
      const guard = await requireRole(req, ['MUZAKKI', 'AUDITOR_SYARIAH'], 'CRYPTO-INSPECT');
      if (!guard.ok) return sendJson(res, guard.status, { ok: false, error: guard.error });

      const storageInfo = await repo.getStorageEngineSummary();
      const isOwnMuzakki = guard.user.role_id === 'MUZAKKI';

      const targetMuzakki = isOwnMuzakki
        ? guard.user
        : await repo.findUserByAccountCode('MZ-024');
      const cipherRow = targetMuzakki
        ? await repo.getPersonalInfoByUserId(targetMuzakki.user_id)
        : null;

      const scopedReqs = await repo.listAccessRequests(isOwnMuzakki ? guard.user.user_id : null);
      const aksTarget =
        scopedReqs.find((r) => r.request_code === 'AKS-025') || scopedReqs[0] || null;

      const allLogs = await repo.listAuditLogs();
      const scopedLogs = isOwnMuzakki
        ? allLogs.filter(
            (l) =>
              l.actor_id === guard.user.user_id || l.target_user_id === guard.user.user_id
          )
        : allLogs;

      return sendJson(res, 200, {
        ok: true,
        zero_knowledge_proof: {
          viewer_role: guard.user.role_label,
          viewer_account_code: guard.user.account_code,
          storage_engine: storageInfo.engine_label,
          postgres_connected: storageInfo.connected,
          db_role_security: storageInfo.role_security || null,
          server_stores_private_key: false,
          private_key_storage_mechanism: 'IndexedDB Non-Extractable CryptoKey',
          personal_info_row: cipherRow
            ? {
                account_code: targetMuzakki.account_code,
                key_version: cipherRow.key_version,
                nonce_b64: cipherRow.nonce,
                auth_tag_b64: cipherRow.auth_tag,
                encrypted_payload_preview: `${cipherRow.encrypted_payload.slice(0, 44)}...`,
                wrapped_aes_key_preview: `${cipherRow.encrypted_session_key.slice(0, 44)}...`,
                is_live_webcrypto: !cipherRow.is_bootstrap_synthetic,
              }
            : null,
          aks025_relay: aksTarget
            ? {
                request_code: aksTarget.request_code,
                status: aksTarget.status,
                requested_fields: aksTarget.requested_fields,
                has_relayed_ciphertext: Boolean(aksTarget.relayed_ciphertext),
                relayed_ciphertext_preview: aksTarget.relayed_ciphertext
                  ? `${aksTarget.relayed_ciphertext.slice(0, 38)}...`
                  : null,
              }
            : null,
          latest_audit_log: scopedLogs[0]
            ? {
                event_code: scopedLogs[0].event_code,
                action: scopedLogs[0].action,
                display_ref: scopedLogs[0].display_ref,
                contains_plaintext_pii: false,
              }
            : null,
        },
      });
    }

    return sendJson(res, 404, { ok: false, error: 'Endpoint API tidak ditemukan.' });
  } catch (err) {
    const code = err && err.statusCode ? err.statusCode : 400;
    return sendJson(res, code, {
      ok: false,
      error: err && err.message ? err.message : 'Terjadi kesalahan pemrosesan permintaan.',
    });
  }
}

module.exports = {
  handleApiRequest,
};
