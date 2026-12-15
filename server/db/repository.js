const crypto = require('crypto');
const { readConfig } = require('../config');
const { getStore, resetStore, maskEmail, buildInitialCipherEnvelope } = require('./store');
const {
  getPool,
  withPgTransaction,
  ensurePostgresReady,
  seedPostgresData,
  getPostgresStatus,
} = require('./postgres');
const {
  assertNoPlaintextIdentity,
  formatWibDisplay,
  recordAuditEvent,
} = require('../services/auditService');

const AGGREGATE_BASELINE = {
  Zakat: { amount: 82500000, count: 88 },
  Infak: { amount: 24000000, count: 45 },
  Sedekah: { amount: 12000000, count: 39 },
  Wakaf: { amount: 7000000, count: 12 },
  initialTrx42Amount: 850000,
};

async function usePg() {
  const cfg = readConfig();
  if ((cfg.isProduction || cfg.DB_MODE === 'postgres') && !cfg.HAS_PG_CREDENTIALS) {
    const err = new Error(
      'Konfigurasi keamanan (CFG-01): Kredensial PostgreSQL wajib diatur pada variabel lingkungan (.env).'
    );
    err.statusCode = 503;
    throw err;
  }
  const ready = await ensurePostgresReady(false);
  if (!ready && cfg.DB_MODE === 'postgres') {
    const err = new Error(
      cfg.isProduction
        ? 'Basis data Cloud PostgreSQL belum terhubung atau gagal diakses.'
        : 'Basis data PostgreSQL (Docker) belum aktif. Jalankan "docker compose up -d" terlebih dahulu (NFR-08).'
    );
    err.statusCode = 503;
    throw err;
  }
  return ready;
}

// ============================================================================
// AUDIT LOGGING (SQL & Fallback — AUD-01 & AUD-02)
// ============================================================================
async function insertAuditLog(params) {
  assertNoPlaintextIdentity(params);
  if (await usePg()) {
    const pool = getPool();
    const maxRes = await pool.query(
      `SELECT COALESCE(MAX(SUBSTRING(event_code FROM 5)::int), 108) AS max_num
       FROM access_logs WHERE event_code ~ '^EVT-[0-9]+$'`
    );
    const nextNum = (maxRes.rows[0]?.max_num || 108) + 1;
    const eventCode = params.eventCode || `EVT-${nextNum}`;
    const nowIso = params.timestamp || new Date().toISOString();
    const displayTime = params.displayTime || formatWibDisplay(new Date(nowIso));
    const actorRoleLabel = params.actorRoleLabel || 'Sistem';
    const objectRef = params.objectRef || 'SYS-001';
    const displayRef = `${eventCode} · ${objectRef} · ${actorRoleLabel}`;

    const { rows } = await pool.query(
      `INSERT INTO access_logs (
        log_id, event_code, actor_id, actor_role, actor_role_label,
        target_user_id, request_id, object_ref, action, data_type,
        purpose, decision, result_code, timestamp, display_time, display_ref
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
      RETURNING *`,
      [
        crypto.randomUUID(),
        eventCode,
        params.actorId || null,
        params.actorRole || 'SYSTEM',
        actorRoleLabel,
        params.targetUserId || null,
        params.requestId || null,
        objectRef,
        params.action,
        params.dataType || 'METADATA',
        params.purpose || '-',
        params.decision || 'DICATAT',
        params.resultCode || 'OK',
        nowIso,
        displayTime,
        displayRef,
      ]
    );
    return rows[0];
  }
  return recordAuditEvent(getStore(), params);
}

// ============================================================================
// RESET SIMULASI
// ============================================================================
async function resetSimulationData() {
  resetStore();
  if (await usePg()) {
    await seedPostgresData();
  }
}

// ============================================================================
// USERS, ACCOUNT STATUS (AUTH-02), & SESSIONS
// ============================================================================
async function findUserByEmail(email) {
  if (await usePg()) {
    const { rows } = await getPool().query('SELECT * FROM users WHERE email = $1 LIMIT 1', [email]);
    return rows[0] || null;
  }
  return getStore().users.find((u) => u.email === email) || null;
}

async function findUserByAccountCode(accountCode) {
  if (await usePg()) {
    const { rows } = await getPool().query(
      'SELECT * FROM users WHERE account_code = $1 LIMIT 1',
      [accountCode]
    );
    return rows[0] || null;
  }
  return getStore().users.find((u) => u.account_code === accountCode) || null;
}

async function updateUserAccountStatus(accountCode, newStatus) {
  if (await usePg()) {
    return withPgTransaction(async (client) => {
      const { rows } = await client.query(
        `UPDATE users SET account_status = $1 WHERE account_code = $2 RETURNING *`,
        [newStatus, accountCode]
      );
      if (!rows[0]) return null;
      if (newStatus !== 'ACTIVE') {
        await client.query('DELETE FROM sessions WHERE user_id = $1', [rows[0].user_id]);
      }
      return rows[0];
    });
  }

  const store = getStore();
  const user = store.users.find((u) => u.account_code === accountCode);
  if (!user) return null;
  user.account_status = newStatus;
  if (newStatus !== 'ACTIVE') {
    for (const [tok, sess] of store.sessions.entries()) {
      if (sess.userId === user.user_id) {
        store.sessions.delete(tok);
      }
    }
  }
  return user;
}

async function createMuzakkiAccount({ email, passwordHash, publicKey, encryptedProfile }) {
  const cfg = readConfig();
  if (await usePg()) {
    let existing = await findUserByEmail(email);
    if (existing) return existing;

    return withPgTransaction(async (client) => {
      const maxRes = await client.query(
        `SELECT COALESCE(MAX(SUBSTRING(account_code FROM 4)::int), 105) AS max_num
         FROM users WHERE account_code ~ '^MZ-[0-9]+$'`
      );
      const nextNum = (maxRes.rows[0]?.max_num || 105) + 1;
      const code = `MZ-${String(nextNum).padStart(3, '0')}`;
      const userId = crypto.randomUUID();

      const userRes = await client.query(
        `INSERT INTO users (
          user_id, account_code, username, email, masked_email,
          password_hash, role_id, role_label, public_key, account_status
        ) VALUES ($1,$2,$3,$4,$5,$6,'MUZAKKI','Muzakki',$7,'ACTIVE')
        RETURNING *`,
        [
          userId,
          code,
          code.toLowerCase().replace('-', '_'),
          email,
          maskEmail(email),
          passwordHash,
          publicKey || null,
        ]
      );
      const createdUser = userRes.rows[0];

      const env =
        encryptedProfile && encryptedProfile.encrypted_payload
          ? {
              info_id: crypto.randomUUID(),
              encrypted_payload: String(encryptedProfile.encrypted_payload),
              nonce: String(encryptedProfile.nonce),
              auth_tag: String(encryptedProfile.auth_tag),
              encrypted_session_key: String(encryptedProfile.encrypted_session_key),
              key_version: String(encryptedProfile.key_version || cfg.KEY_VERSION),
              is_bootstrap_synthetic: false,
            }
          : buildInitialCipherEnvelope();

      await client.query(
        `INSERT INTO personal_info (
          info_id, user_id, encrypted_payload, nonce, auth_tag,
          encrypted_session_key, key_version, is_bootstrap_synthetic
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          env.info_id,
          createdUser.user_id,
          env.encrypted_payload,
          env.nonce,
          env.auth_tag,
          env.encrypted_session_key,
          env.key_version,
          Boolean(env.is_bootstrap_synthetic),
        ]
      );

      return createdUser;
    });
  }

  const store = getStore();
  let existing = store.users.find((u) => u.email === email);
  if (!existing) {
    const nextNum = store.nextMuzakkiNumber++;
    const code = `MZ-${String(nextNum).padStart(3, '0')}`;
    existing = {
      user_id: crypto.randomUUID(),
      account_code: code,
      username: code.toLowerCase().replace('-', '_'),
      email,
      masked_email: maskEmail(email),
      password_hash: passwordHash,
      role_id: 'MUZAKKI',
      role_label: 'Muzakki',
      public_key: publicKey || null,
      account_status: 'ACTIVE',
      created_at: new Date().toISOString(),
    };
    store.users.push(existing);

    const envelope =
      encryptedProfile && encryptedProfile.encrypted_payload
        ? {
            info_id: crypto.randomUUID(),
            user_id: existing.user_id,
            encrypted_payload: String(encryptedProfile.encrypted_payload),
            nonce: String(encryptedProfile.nonce),
            auth_tag: String(encryptedProfile.auth_tag),
            encrypted_session_key: String(encryptedProfile.encrypted_session_key),
            key_version: String(encryptedProfile.key_version || cfg.KEY_VERSION),
            is_bootstrap_synthetic: false,
            updated_at: new Date().toISOString(),
          }
        : {
            user_id: existing.user_id,
            ...buildInitialCipherEnvelope(),
          };
    store.personal_info.push(envelope);
  }
  return existing;
}

async function createSession(token, user, ttlMs) {
  const expiresAt = new Date(Date.now() + ttlMs);
  if (await usePg()) {
    await getPool().query(
      `INSERT INTO sessions (token, user_id, role_id, expires_at)
       VALUES ($1, $2, $3, $4)`,
      [token, user.user_id, user.role_id, expiresAt.toISOString()]
    );
    return;
  }
  getStore().sessions.set(token, {
    userId: user.user_id,
    roleId: user.role_id,
    expiresAt: expiresAt.getTime(),
  });
}

async function getSessionUser(token) {
  if (!token) return null;
  if (await usePg()) {
    const pool = getPool();
    const { rows } = await pool.query(
      `SELECT s.token, s.expires_at, u.*
       FROM sessions s
       JOIN users u ON u.user_id = s.user_id
       WHERE s.token = $1 LIMIT 1`,
      [token]
    );
    if (!rows[0]) return null;
    // AUTH-02: Pastikan sesi belum kedaluwarsa DAN status akun masih ACTIVE
    if (
      new Date(rows[0].expires_at).getTime() <= Date.now() ||
      rows[0].account_status !== 'ACTIVE'
    ) {
      await pool.query('DELETE FROM sessions WHERE token = $1', [token]);
      return null;
    }
    return { token, user: rows[0] };
  }

  const store = getStore();
  const session = store.sessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    store.sessions.delete(token);
    return null;
  }
  const user = store.users.find((u) => u.user_id === session.userId);
  if (!user || user.account_status !== 'ACTIVE') {
    store.sessions.delete(token);
    return null;
  }
  return { token, user };
}

async function deleteSession(token) {
  if (!token) return;
  if (await usePg()) {
    await getPool().query('DELETE FROM sessions WHERE token = $1', [token]);
    return;
  }
  getStore().sessions.delete(token);
}

async function updateUserPublicKey(userId, publicKey) {
  if (await usePg()) {
    await getPool().query('UPDATE users SET public_key = $1 WHERE user_id = $2', [
      publicKey,
      userId,
    ]);
    return;
  }
  const u = getStore().users.find((item) => item.user_id === userId);
  if (u) u.public_key = publicKey;
}

async function getVerifierInfo() {
  if (await usePg()) {
    const { rows } = await getPool().query(
      `SELECT account_code, public_key FROM users WHERE role_id = 'ADMIN_VERIFIKASI' ORDER BY created_at ASC LIMIT 1`
    );
    return rows[0] || null;
  }
  return getStore().users.find((u) => u.role_id === 'ADMIN_VERIFIKASI') || null;
}

async function listMaskedMuzakkiAccounts() {
  if (await usePg()) {
    const { rows } = await getPool().query(
      `SELECT account_code, masked_email, account_status
       FROM users WHERE role_id = 'MUZAKKI' ORDER BY account_code ASC`
    );
    return rows.map((u) => ({
      account_code: u.account_code,
      masked_email: u.masked_email,
      account_status: u.account_status,
      status_label:
        u.account_status === 'ACTIVE'
          ? 'Aktif · Data pribadi terkunci'
          : 'Nonaktif · Data pribadi terkunci',
    }));
  }
  return getStore()
    .users.filter((u) => u.role_id === 'MUZAKKI')
    .map((u) => ({
      account_code: u.account_code,
      masked_email: u.masked_email,
      account_status: u.account_status,
      status_label:
        u.account_status === 'ACTIVE'
          ? 'Aktif · Data pribadi terkunci'
          : 'Nonaktif · Data pribadi terkunci',
    }));
}

// ============================================================================
// PERSONAL INFO (Zero-Knowledge Ciphertext)
// ============================================================================
async function getPersonalInfoByUserId(userId) {
  if (await usePg()) {
    const { rows } = await getPool().query(
      'SELECT * FROM personal_info WHERE user_id = $1 LIMIT 1',
      [userId]
    );
    return rows[0] || null;
  }
  return getStore().personal_info.find((p) => p.user_id === userId) || null;
}

async function upsertPersonalInfo(userId, envelope) {
  const cfg = readConfig();
  if (await usePg()) {
    const { rows } = await getPool().query(
      `INSERT INTO personal_info (
        info_id, user_id, encrypted_payload, nonce, auth_tag,
        encrypted_session_key, key_version, is_bootstrap_synthetic, updated_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,FALSE,NOW())
      ON CONFLICT (user_id) DO UPDATE SET
        encrypted_payload = EXCLUDED.encrypted_payload,
        nonce = EXCLUDED.nonce,
        auth_tag = EXCLUDED.auth_tag,
        encrypted_session_key = EXCLUDED.encrypted_session_key,
        key_version = EXCLUDED.key_version,
        is_bootstrap_synthetic = FALSE,
        updated_at = NOW()
      RETURNING *`,
      [
        crypto.randomUUID(),
        userId,
        String(envelope.encrypted_payload),
        String(envelope.nonce),
        String(envelope.auth_tag),
        String(envelope.encrypted_session_key),
        String(envelope.key_version || cfg.KEY_VERSION),
      ]
    );
    return rows[0];
  }

  const store = getStore();
  let record = store.personal_info.find((p) => p.user_id === userId);
  if (!record) {
    record = { info_id: crypto.randomUUID(), user_id: userId };
    store.personal_info.push(record);
  }
  record.encrypted_payload = String(envelope.encrypted_payload);
  record.nonce = String(envelope.nonce);
  record.auth_tag = String(envelope.auth_tag);
  record.encrypted_session_key = String(envelope.encrypted_session_key);
  record.key_version = String(envelope.key_version || cfg.KEY_VERSION);
  record.is_bootstrap_synthetic = false;
  record.updated_at = new Date().toISOString();
  return record;
}

// ============================================================================
// TRANSACTIONS & AGGREGATES
// ============================================================================
function normalizeTrxRow(t) {
  return {
    ...t,
    amount: Number(t.amount),
  };
}

async function computeAggregatesFromRows(allRows) {
  const trx42 = allRows.find((t) => t.reference_code === 'TRX-0042');
  const trx42Diff = trx42 ? Number(trx42.amount) - AGGREGATE_BASELINE.initialTrx42Amount : 0;

  const categories = {
    Zakat: { amount: AGGREGATE_BASELINE.Zakat.amount + trx42Diff, count: AGGREGATE_BASELINE.Zakat.count },
    Infak: { amount: AGGREGATE_BASELINE.Infak.amount, count: AGGREGATE_BASELINE.Infak.count },
    Sedekah: { amount: AGGREGATE_BASELINE.Sedekah.amount, count: AGGREGATE_BASELINE.Sedekah.count },
    Wakaf: { amount: AGGREGATE_BASELINE.Wakaf.amount, count: AGGREGATE_BASELINE.Wakaf.count },
  };

  for (const t of allRows) {
    if (t.created_via_simulation && categories[t.category]) {
      categories[t.category].amount += Number(t.amount);
      categories[t.category].count += 1;
    }
  }

  const totalAmount =
    categories.Zakat.amount +
    categories.Infak.amount +
    categories.Sedekah.amount +
    categories.Wakaf.amount;
  const totalCount =
    categories.Zakat.count +
    categories.Infak.count +
    categories.Sedekah.count +
    categories.Wakaf.count;

  return {
    total_amount: totalAmount,
    total_count: totalCount,
    category_count: 4,
    identity_access: 'Dibatasi',
    breakdown: categories,
  };
}

async function getAllTransactionsRaw() {
  if (await usePg()) {
    const { rows } = await getPool().query(
      'SELECT * FROM transactions ORDER BY created_at DESC, reference_code DESC'
    );
    return rows.map(normalizeTrxRow);
  }
  return getStore().transactions.map(normalizeTrxRow);
}

function formatIndonesianWibLabels(dateObj = new Date()) {
  const monthsFull = [
    'Januari',
    'Februari',
    'Maret',
    'April',
    'Mei',
    'Juni',
    'Juli',
    'Agustus',
    'September',
    'Oktober',
    'November',
    'Desember',
  ];
  const monthsShort = [
    'Jan',
    'Feb',
    'Mar',
    'Apr',
    'Mei',
    'Jun',
    'Jul',
    'Agu',
    'Sep',
    'Okt',
    'Nov',
    'Des',
  ];
  const wib = new Date(dateObj.getTime() + 7 * 3600 * 1000);
  const dd = String(wib.getUTCDate()).padStart(2, '0');
  const mIdx = wib.getUTCMonth();
  const yyyy = wib.getUTCFullYear();
  const hh = String(wib.getUTCHours()).padStart(2, '0');
  const mm = String(wib.getUTCMinutes()).padStart(2, '0');
  return {
    shortDate: `${dd} ${monthsShort[mIdx]} ${yyyy}`,
    fullDate: `${dd} ${monthsFull[mIdx]} ${yyyy} · ${hh}.${mm} WIB`,
  };
}

async function insertTransaction({
  targetUser,
  accountCode,
  category,
  amount,
  dateLabel,
  paymentMethod = 'Transfer bank',
}) {
  const cleanMethod = String(paymentMethod || 'Transfer bank').trim() || 'Transfer bank';
  let shortDate;
  let fullDate;
  if (dateLabel && String(dateLabel).trim()) {
    const cleanLabel = String(dateLabel).trim();
    shortDate = cleanLabel.replace('Desember', 'Des');
    fullDate = `${cleanLabel} · 10.00 WIB`;
  } else {
    const generated = formatIndonesianWibLabels(new Date());
    shortDate = generated.shortDate;
    fullDate = generated.fullDate;
  }

  if (await usePg()) {
    const pool = getPool();
    const maxRes = await pool.query(
      `SELECT COALESCE(MAX(SUBSTRING(reference_code FROM 5)::int), 43) AS max_num
       FROM transactions WHERE reference_code ~ '^TRX-[0-9]+$'`
    );
    const nextNum = (maxRes.rows[0]?.max_num || 43) + 1;
    const refCode = `TRX-${String(nextNum).padStart(4, '0')}`;

    const { rows } = await pool.query(
      `INSERT INTO transactions (
        trx_id, reference_code, user_id, account_code, category, amount,
        payment_method, transaction_date, display_date_short, display_date_full,
        status, muzakki_status, include_in_muzakki_initial, created_via_simulation
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,NOW(),$8,$9,'Tercatat','Berhasil',TRUE,TRUE)
      RETURNING *`,
      [
        crypto.randomUUID(),
        refCode,
        targetUser.user_id,
        accountCode,
        category,
        amount,
        cleanMethod,
        shortDate,
        fullDate,
      ]
    );
    const created = normalizeTrxRow(rows[0]);
    const aggregates = await computeAggregatesFromRows(await getAllTransactionsRaw());
    return { transaction: created, aggregates };
  }

  const store = getStore();
  const nextNum = store.nextTrxNumber++;
  const refCode = `TRX-${String(nextNum).padStart(4, '0')}`;
  const newTrx = {
    trx_id: crypto.randomUUID(),
    reference_code: refCode,
    user_id: targetUser.user_id,
    account_code: accountCode,
    category,
    amount,
    payment_method: cleanMethod,
    transaction_date: new Date().toISOString(),
    display_date_short: shortDate,
    display_date_full: fullDate,
    status: 'Tercatat',
    muzakki_status: 'Berhasil',
    include_in_muzakki_initial: true,
    created_via_simulation: true,
    created_at: new Date().toISOString(),
  };
  store.transactions.unshift(newTrx);
  store.addedTransactionsDelta.push({ category, amount });
  const aggregates = await computeAggregatesFromRows(store.transactions);
  return { transaction: newTrx, aggregates };
}

async function updateTransactionByCode(refCode, updates) {
  if (await usePg()) {
    const pool = getPool();
    const existingRes = await pool.query(
      'SELECT * FROM transactions WHERE reference_code = $1 LIMIT 1',
      [refCode]
    );
    if (!existingRes.rows[0]) return null;
    const current = normalizeTrxRow(existingRes.rows[0]);

    const newAmount = updates.amount !== undefined ? updates.amount : current.amount;
    const newCategory = updates.category !== undefined ? updates.category : current.category;
    const newStatus = updates.status !== undefined ? updates.status : current.status;

    const { rows } = await pool.query(
      `UPDATE transactions
       SET amount = $1, category = $2, status = $3
       WHERE reference_code = $4
       RETURNING *`,
      [newAmount, newCategory, newStatus, refCode]
    );
    const updated = normalizeTrxRow(rows[0]);
    const aggregates = await computeAggregatesFromRows(await getAllTransactionsRaw());
    return { transaction: updated, aggregates };
  }

  const store = getStore();
  const trx = store.transactions.find((t) => t.reference_code === refCode);
  if (!trx) return null;
  if (updates.amount !== undefined) trx.amount = updates.amount;
  if (updates.category !== undefined) trx.category = updates.category;
  if (updates.status !== undefined) trx.status = updates.status;
  const aggregates = await computeAggregatesFromRows(store.transactions);
  return { transaction: trx, aggregates };
}

// ============================================================================
// ACCESS REQUESTS & DATA CONSENT (DB-01, DB-02, DB-03)
// ============================================================================
function upsertMemoryDataConsent(store, record) {
  const existingIdx = store.data_consent.findIndex((c) => c.request_id === record.request_id);
  if (existingIdx !== -1) {
    store.data_consent[existingIdx] = {
      ...store.data_consent[existingIdx],
      ...record,
    };
    return store.data_consent[existingIdx];
  }
  const created = {
    consent_id: crypto.randomUUID(),
    ...record,
  };
  store.data_consent.unshift(created);
  return created;
}

async function refreshExpiredRequestsSqlOrMem() {
  if (await usePg()) {
    // DB-02 & DB-03: Pembaruan kedaluwarsa pada access_requests DAN data_consent dalam 1 transaksi atomik
    await withPgTransaction(async (client) => {
      await client.query(
        `UPDATE access_requests
         SET status = 'Kedaluwarsa',
             relayed_ciphertext = NULL,
             relayed_nonce = NULL,
             relayed_auth_tag = NULL,
             relayed_wrapped_key = NULL
         WHERE status IN ('Menunggu', 'Disetujui') AND expires_at <= NOW()`
      );

      await client.query(
        `UPDATE data_consent
         SET status = 'Kedaluwarsa'
         WHERE status IN ('Menunggu', 'Disetujui') AND expires_at <= NOW()`
      );
    });
    return;
  }

  const store = getStore();
  const nowMs = Date.now();
  const expiredReqIds = new Set();

  for (const r of store.access_requests) {
    if (['Menunggu', 'Disetujui'].includes(r.status) && new Date(r.expires_at).getTime() <= nowMs) {
      r.status = 'Kedaluwarsa';
      r.relayed_ciphertext = null;
      r.relayed_nonce = null;
      r.relayed_auth_tag = null;
      r.relayed_wrapped_key = null;
      expiredReqIds.add(r.request_id);
    }
  }

  for (const c of store.data_consent) {
    if (
      ['Menunggu', 'Disetujui'].includes(c.status) &&
      (expiredReqIds.has(c.request_id) || new Date(c.expires_at).getTime() <= nowMs)
    ) {
      c.status = 'Kedaluwarsa';
    }
  }
}

async function listAccessRequests(userFilterId = null) {
  await refreshExpiredRequestsSqlOrMem();
  if (await usePg()) {
    const pool = getPool();
    const { rows } = userFilterId
      ? await pool.query(
          'SELECT * FROM access_requests WHERE user_id = $1 ORDER BY requested_at DESC',
          [userFilterId]
        )
      : await pool.query('SELECT * FROM access_requests ORDER BY requested_at DESC');
    return rows;
  }
  const list = getStore().access_requests;
  return userFilterId ? list.filter((r) => r.user_id === userFilterId) : list;
}

async function listDataConsents(userFilterId = null) {
  await refreshExpiredRequestsSqlOrMem();
  if (await usePg()) {
    const pool = getPool();
    const { rows } = userFilterId
      ? await pool.query('SELECT * FROM data_consent WHERE user_id = $1', [userFilterId])
      : await pool.query('SELECT * FROM data_consent');
    return rows;
  }
  const list = getStore().data_consent;
  return userFilterId ? list.filter((c) => c.user_id === userFilterId) : list;
}

async function findAccessRequestByCode(requestCode) {
  await refreshExpiredRequestsSqlOrMem();
  if (await usePg()) {
    const { rows } = await getPool().query(
      'SELECT * FROM access_requests WHERE request_code = $1 LIMIT 1',
      [requestCode]
    );
    return rows[0] || null;
  }
  return getStore().access_requests.find((r) => r.request_code === requestCode) || null;
}

async function submitAccessRequest({
  adminUser,
  targetUser,
  requestedField,
  purpose,
  expiresLabel,
  durationDays,
  expiresAtIso,
  reuseDemoCase,
  createNew,
}) {
  if (await usePg()) {
    return withPgTransaction(async (client) => {
      if (!createNew && reuseDemoCase !== false && targetUser.account_code === 'MZ-024') {
        const check025 = await client.query(
          `SELECT * FROM access_requests WHERE request_code = 'AKS-025' LIMIT 1`
        );
        if (check025.rows[0]) {
          const nextExp = expiresAtIso || '2099-12-15T10:00:00.000Z';
          const { rows } = await client.query(
            `UPDATE access_requests
             SET requested_fields = $1,
                 purpose = $2,
                 status = 'Menunggu',
                 relayed_ciphertext = NULL,
                 relayed_nonce = NULL,
                 relayed_auth_tag = NULL,
                 relayed_wrapped_key = NULL,
                 requested_at = NOW(),
                 decided_at = NULL,
                 expires_at = $3,
                 display_expires_short = 'Hingga 15 Des 2026',
                 display_expires_full = $4
             WHERE request_code = 'AKS-025'
             RETURNING *`,
            [requestedField, purpose, nextExp, expiresLabel]
          );
          await client.query(
            `INSERT INTO data_consent (
               consent_id, request_id, request_code, user_id, purpose,
               fields_scope, status, granted_at, revoked_at, expires_at
             ) VALUES ($1,$2,'AKS-025',$3,$4,$5,'Menunggu',NULL,NULL,$6)
             ON CONFLICT (request_id) DO UPDATE SET
               purpose = EXCLUDED.purpose,
               fields_scope = EXCLUDED.fields_scope,
               status = 'Menunggu',
               granted_at = NULL,
               revoked_at = NULL,
               expires_at = EXCLUDED.expires_at`,
            [
              crypto.randomUUID(),
              rows[0].request_id,
              targetUser.user_id,
              purpose,
              requestedField,
              nextExp,
            ]
          );
          return rows[0];
        }
      }

      const maxRes = await client.query(
        `SELECT COALESCE(MAX(SUBSTRING(request_code FROM 5)::int), 25) AS max_num
         FROM access_requests WHERE request_code ~ '^AKS-[0-9]+$'`
      );
      const code = `AKS-${String((maxRes.rows[0]?.max_num || 25) + 1).padStart(3, '0')}`;
      const days = Math.min(Math.max(Number(durationDays || 7), 1), 7);
      const expIso = expiresAtIso || new Date(Date.now() + days * 24 * 3600 * 1000).toISOString();

      const { rows } = await client.query(
        `INSERT INTO access_requests (
          request_id, request_code, admin_id, admin_role_label, requester_short,
          user_id, account_code, requested_fields, purpose, status,
          requested_at, expires_at, display_expires_short, display_expires_full
        ) VALUES ($1,$2,$3,'Admin Verifikasi','Verifikasi',$4,$5,$6,$7,'Menunggu',NOW(),$8,'Hingga 15 Des 2026',$9)
        RETURNING *`,
        [
          crypto.randomUUID(),
          code,
          adminUser.user_id,
          targetUser.user_id,
          targetUser.account_code,
          requestedField,
          purpose,
          expIso,
          expiresLabel,
        ]
      );

      await client.query(
        `INSERT INTO data_consent (
          consent_id, request_id, request_code, user_id, purpose,
          fields_scope, status, granted_at, revoked_at, expires_at
        ) VALUES ($1,$2,$3,$4,$5,$6,'Menunggu',NULL,NULL,$7)
        ON CONFLICT (request_id) DO UPDATE SET
          status = 'Menunggu',
          granted_at = NULL,
          revoked_at = NULL,
          expires_at = EXCLUDED.expires_at`,
        [
          crypto.randomUUID(),
          rows[0].request_id,
          code,
          targetUser.user_id,
          purpose,
          requestedField,
          expIso,
        ]
      );

      return rows[0];
    });
  }

  const store = getStore();
  let targetReq = store.access_requests.find(
    (r) =>
      r.request_code === 'AKS-025' &&
      reuseDemoCase !== false &&
      targetUser.account_code === 'MZ-024'
  );
  if (targetReq && createNew !== true) {
    const nextExp = expiresAtIso || '2099-12-15T10:00:00.000Z';
    targetReq.requested_fields = requestedField;
    targetReq.purpose = purpose;
    targetReq.status = 'Menunggu';
    targetReq.relayed_ciphertext = null;
    targetReq.relayed_nonce = null;
    targetReq.relayed_auth_tag = null;
    targetReq.relayed_wrapped_key = null;
    targetReq.requested_at = new Date().toISOString();
    targetReq.decided_at = null;
    targetReq.expires_at = nextExp;
    targetReq.display_expires_short = 'Hingga 15 Des 2026';
    targetReq.display_expires_full = expiresLabel;
    upsertMemoryDataConsent(store, {
      request_id: targetReq.request_id,
      request_code: targetReq.request_code,
      user_id: targetUser.user_id,
      purpose,
      fields_scope: requestedField,
      status: 'Menunggu',
      granted_at: null,
      revoked_at: null,
      expires_at: nextExp,
    });
    return targetReq;
  }

  const code = `AKS-${String(store.nextReqNumber++).padStart(3, '0')}`;
  const days = Math.min(Math.max(Number(durationDays || 7), 1), 7);
  const expIso = expiresAtIso || new Date(Date.now() + days * 24 * 3600 * 1000).toISOString();
  targetReq = {
    request_id: crypto.randomUUID(),
    request_code: code,
    admin_id: adminUser.user_id,
    admin_role_label: 'Admin Verifikasi',
    requester_short: 'Verifikasi',
    user_id: targetUser.user_id,
    account_code: targetUser.account_code,
    requested_fields: requestedField,
    purpose,
    status: 'Menunggu',
    relayed_ciphertext: null,
    relayed_nonce: null,
    relayed_auth_tag: null,
    relayed_wrapped_key: null,
    relayed_mode: null,
    requested_at: new Date().toISOString(),
    decided_at: null,
    expires_at: expIso,
    display_expires_short: 'Hingga 15 Des 2026',
    display_expires_full: expiresLabel,
  };
  store.access_requests.unshift(targetReq);
  upsertMemoryDataConsent(store, {
    request_id: targetReq.request_id,
    request_code: targetReq.request_code,
    user_id: targetUser.user_id,
    purpose,
    fields_scope: requestedField,
    status: 'Menunggu',
    granted_at: null,
    revoked_at: null,
    expires_at: expIso,
  });
  return targetReq;
}

async function saveAccessDecision({ reqItem, userId, decision, relayedEnvelope }) {
  const decidedAt = new Date().toISOString();
  if (await usePg()) {
    // DB-01 & DB-02: Satu transaksi atomik dengan relasi 1:1 UNIQUE(request_id)
    return withPgTransaction(async (client) => {
      const { rows } = await client.query(
        `UPDATE access_requests
         SET status = $1,
             decided_at = $2,
             relayed_ciphertext = $3,
             relayed_nonce = $4,
             relayed_auth_tag = $5,
             relayed_wrapped_key = $6,
             relayed_mode = $7
         WHERE request_code = $8
         RETURNING *`,
        [
          decision,
          decidedAt,
          decision === 'Disetujui' ? String(relayedEnvelope.ciphertext) : null,
          decision === 'Disetujui' ? String(relayedEnvelope.nonce) : null,
          decision === 'Disetujui' ? String(relayedEnvelope.auth_tag || '') : null,
          decision === 'Disetujui' ? String(relayedEnvelope.wrapped_key || '') : null,
          decision === 'Disetujui' ? String(relayedEnvelope.mode || 'RSA-OAEP+AES-256-GCM') : null,
          reqItem.request_code,
        ]
      );

      await client.query(
        `INSERT INTO data_consent (
          consent_id, request_id, request_code, user_id, purpose,
          fields_scope, status, granted_at, revoked_at, expires_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL,$9)
        ON CONFLICT (request_id) DO UPDATE SET
          status = EXCLUDED.status,
          granted_at = EXCLUDED.granted_at,
          revoked_at = NULL,
          expires_at = EXCLUDED.expires_at`,
        [
          crypto.randomUUID(),
          reqItem.request_id,
          reqItem.request_code,
          userId,
          reqItem.purpose,
          reqItem.requested_fields,
          decision,
          decision === 'Disetujui' ? decidedAt : null,
          reqItem.expires_at,
        ]
      );

      return rows[0];
    });
  }

  const store = getStore();
  reqItem.status = decision;
  reqItem.decided_at = decidedAt;
  if (decision === 'Disetujui') {
    reqItem.relayed_ciphertext = String(relayedEnvelope.ciphertext);
    reqItem.relayed_nonce = String(relayedEnvelope.nonce);
    reqItem.relayed_auth_tag = String(relayedEnvelope.auth_tag || '');
    reqItem.relayed_wrapped_key = String(relayedEnvelope.wrapped_key || '');
    reqItem.relayed_mode = String(relayedEnvelope.mode || 'RSA-OAEP+AES-256-GCM');
  } else {
    reqItem.relayed_ciphertext = null;
    reqItem.relayed_nonce = null;
    reqItem.relayed_auth_tag = null;
    reqItem.relayed_wrapped_key = null;
  }
  upsertMemoryDataConsent(store, {
    request_id: reqItem.request_id,
    request_code: reqItem.request_code,
    user_id: userId,
    purpose: reqItem.purpose,
    fields_scope: reqItem.requested_fields,
    status: decision,
    granted_at: decision === 'Disetujui' ? decidedAt : null,
    revoked_at: null,
    expires_at: reqItem.expires_at,
  });
  return reqItem;
}

async function revokeActiveConsent(reqItem, options = {}) {
  const revokedAtIso = new Date().toISOString();
  if (await usePg()) {
    // DB-02: Transaksi atomik pencabutan persetujuan pada kedua tabel (rollback jika gagal)
    return withPgTransaction(async (client) => {
      const { rows } = await client.query(
        `UPDATE access_requests
         SET status = 'Dicabut',
             relayed_ciphertext = NULL,
             relayed_nonce = NULL,
             relayed_auth_tag = NULL,
             relayed_wrapped_key = NULL
         WHERE request_code = $1
         RETURNING *`,
        [reqItem.request_code]
      );

      if (options.simulateMidTransactionError) {
        throw new Error('Simulasi kegagalan di tengah transaksi pencabutan.');
      }

      await client.query(
        `INSERT INTO data_consent (
           consent_id, request_id, request_code, user_id, purpose,
           fields_scope, status, granted_at, revoked_at, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,'Dicabut',$7,$8,$9)
         ON CONFLICT (request_id) DO UPDATE SET
           status = 'Dicabut',
           revoked_at = EXCLUDED.revoked_at`,
        [
          crypto.randomUUID(),
          reqItem.request_id,
          reqItem.request_code,
          reqItem.user_id,
          reqItem.purpose,
          reqItem.requested_fields,
          reqItem.decided_at,
          revokedAtIso,
          reqItem.expires_at,
        ]
      );

      return rows[0];
    });
  }

  // Fallback in-memory juga menerapkan rollback snapshot atomik jika terjadi kegagalan
  const store = getStore();
  const prevReqSnapshot = { ...reqItem };
  const existingConsent = store.data_consent.find((c) => c.request_id === reqItem.request_id);
  const prevConsentSnapshot = existingConsent ? { ...existingConsent } : null;

  try {
    reqItem.status = 'Dicabut';
    reqItem.relayed_ciphertext = null;
    reqItem.relayed_nonce = null;
    reqItem.relayed_auth_tag = null;
    reqItem.relayed_wrapped_key = null;

    if (options.simulateMidTransactionError) {
      throw new Error('Simulasi kegagalan di tengah transaksi pencabutan.');
    }

    upsertMemoryDataConsent(store, {
      request_id: reqItem.request_id,
      request_code: reqItem.request_code,
      user_id: reqItem.user_id,
      purpose: reqItem.purpose,
      fields_scope: reqItem.requested_fields,
      status: 'Dicabut',
      revoked_at: revokedAtIso,
      expires_at: reqItem.expires_at,
    });
    return reqItem;
  } catch (err) {
    Object.assign(reqItem, prevReqSnapshot);
    if (prevConsentSnapshot && existingConsent) {
      Object.assign(existingConsent, prevConsentSnapshot);
    }
    throw err;
  }
}

// ============================================================================
// PRIVACY: EXPORT & DELETION REQUESTS + AUDIT OVERVIEW (DB-02 & DB-03)
// ============================================================================
async function getPrivacyStatusForUser(userId) {
  if (await usePg()) {
    const pool = getPool();
    const delRes = await pool.query(
      `SELECT * FROM data_requests WHERE user_id = $1 AND request_type = 'DELETE' ORDER BY submitted_at DESC LIMIT 1`,
      [userId]
    );
    const expRes = await pool.query(
      `SELECT * FROM data_requests WHERE user_id = $1 AND request_type = 'EXPORT' ORDER BY submitted_at DESC LIMIT 1`,
      [userId]
    );
    return {
      latestDelete: delRes.rows[0] || null,
      latestExport: expRes.rows[0] || null,
    };
  }
  const store = getStore();
  return {
    latestDelete:
      store.data_requests.find((d) => d.user_id === userId && d.request_type === 'DELETE') || null,
    latestExport:
      store.data_requests.find((d) => d.user_id === userId && d.request_type === 'EXPORT') || null,
  };
}

async function createDataRequestRecord({
  userId,
  requestType,
  status,
  processedAt,
  retentionNote,
}) {
  const prefix = requestType === 'EXPORT' ? 'EXP' : 'DEL';
  if (await usePg()) {
    const pool = getPool();
    const cntRes = await pool.query('SELECT COUNT(*)::int AS cnt FROM data_requests');
    const ref = `${prefix}-${String((cntRes.rows[0]?.cnt || 0) + 1).padStart(3, '0')}`;
    const { rows } = await pool.query(
      `INSERT INTO data_requests (
        data_request_id, request_ref, user_id, request_type, status, submitted_at, processed_at, retention_note
      ) VALUES ($1,$2,$3,$4,$5,NOW(),$6,$7)
      RETURNING *`,
      [crypto.randomUUID(), ref, userId, requestType, status, processedAt, retentionNote]
    );
    return rows[0];
  }

  const store = getStore();
  const rec = {
    data_request_id: crypto.randomUUID(),
    request_ref: `${prefix}-${String(store.data_requests.length + 1).padStart(3, '0')}`,
    user_id: userId,
    request_type: requestType,
    status,
    submitted_at: new Date().toISOString(),
    processed_at: processedAt,
    retention_note: retentionNote,
  };
  store.data_requests.unshift(rec);
  return rec;
}

async function revokeAllUserActiveAccess(userId) {
  const nowIso = new Date().toISOString();
  if (await usePg()) {
    // DB-02 & DB-03: Cabut massal access_requests DAN sinkronkan data_consent dalam 1 transaksi
    await withPgTransaction(async (client) => {
      const { rows: affectedReqs } = await client.query(
        `UPDATE access_requests
         SET status = 'Dicabut',
             relayed_ciphertext = NULL,
             relayed_nonce = NULL,
             relayed_auth_tag = NULL,
             relayed_wrapped_key = NULL
         WHERE user_id = $1 AND status IN ('Menunggu', 'Disetujui')
         RETURNING *`,
        [userId]
      );

      await client.query(
        `UPDATE data_consent
         SET status = 'Dicabut', revoked_at = NOW()
         WHERE user_id = $1 AND status IN ('Menunggu', 'Disetujui')`,
        [userId]
      );

      for (const reqRow of affectedReqs) {
        await client.query(
          `INSERT INTO data_consent (
             consent_id, request_id, request_code, user_id, purpose,
             fields_scope, status, granted_at, revoked_at, expires_at
           ) VALUES ($1,$2,$3,$4,$5,$6,'Dicabut',$7,NOW(),$8)
           ON CONFLICT (request_id) DO UPDATE SET
             status = 'Dicabut',
             revoked_at = NOW()`,
          [
            crypto.randomUUID(),
            reqRow.request_id,
            reqRow.request_code,
            userId,
            reqRow.purpose,
            reqRow.requested_fields,
            reqRow.decided_at,
            reqRow.expires_at,
          ]
        );
      }
    });
    return;
  }

  const store = getStore();
  for (const r of store.access_requests) {
    if (r.user_id === userId && ['Menunggu', 'Disetujui'].includes(r.status)) {
      r.status = 'Dicabut';
      r.relayed_ciphertext = null;
      r.relayed_nonce = null;
      r.relayed_auth_tag = null;
      r.relayed_wrapped_key = null;
      upsertMemoryDataConsent(store, {
        request_id: r.request_id,
        request_code: r.request_code,
        user_id: userId,
        purpose: r.purpose,
        fields_scope: r.requested_fields,
        status: 'Dicabut',
        revoked_at: nowIso,
        expires_at: r.expires_at,
      });
    }
  }
  for (const c of store.data_consent) {
    if (c.user_id === userId && ['Menunggu', 'Disetujui'].includes(c.status)) {
      c.status = 'Dicabut';
      c.revoked_at = nowIso;
    }
  }
}

async function listAuditLogs() {
  if (await usePg()) {
    const { rows } = await getPool().query(
      'SELECT * FROM access_logs ORDER BY timestamp DESC, event_code DESC'
    );
    return rows;
  }
  return getStore().access_logs;
}

async function getLatestDeletionGlobal() {
  if (await usePg()) {
    const { rows } = await getPool().query(
      `SELECT * FROM data_requests WHERE request_type = 'DELETE' ORDER BY submitted_at DESC LIMIT 1`
    );
    return rows[0] || null;
  }
  return getStore().data_requests.find((d) => d.request_type === 'DELETE') || null;
}

async function getStorageEngineSummary() {
  await ensurePostgresReady(false);
  return getPostgresStatus();
}

module.exports = {
  insertAuditLog,
  resetSimulationData,
  findUserByEmail,
  findUserByAccountCode,
  updateUserAccountStatus,
  createMuzakkiAccount,
  createSession,
  getSessionUser,
  deleteSession,
  updateUserPublicKey,
  getVerifierInfo,
  listMaskedMuzakkiAccounts,
  getPersonalInfoByUserId,
  upsertPersonalInfo,
  getAllTransactionsRaw,
  computeAggregatesFromRows,
  insertTransaction,
  updateTransactionByCode,
  listAccessRequests,
  listDataConsents,
  findAccessRequestByCode,
  submitAccessRequest,
  saveAccessDecision,
  revokeActiveConsent,
  getPrivacyStatusForUser,
  createDataRequestRecord,
  revokeAllUserActiveAccess,
  listAuditLogs,
  getLatestDeletionGlobal,
  getStorageEngineSummary,
};
