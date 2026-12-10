const crypto = require('crypto');
const { hashPassword } = require('../security/password');
const { KEY_VERSION } = require('../config');

function maskEmail(email) {
  if (!email || !email.includes('@')) return 'm••••••@contoh.id';
  const [local, domain] = email.split('@');
  const first = local[0] || 'm';
  return `${first}••••••@${domain}`;
}

function buildInitialCipherEnvelope() {
  // Paket ciphertext sintetis awal (AES-256-GCM + RSA-OAEP wrapped session key).
  // Saat Muzakki membuka aplikasi di peramban, Web Crypto API secara otomatis
  // menghasilkan pasangan kunci RSA-OAEP perangkat dan memperbarui paket ini dengan ciphertext asli.
  return {
    info_id: crypto.randomUUID(),
    encrypted_payload: crypto.randomBytes(96).toString('base64'),
    nonce: crypto.randomBytes(12).toString('base64'),
    auth_tag: crypto.randomBytes(16).toString('base64'),
    encrypted_session_key: crypto.randomBytes(256).toString('base64'),
    key_version: KEY_VERSION,
    is_bootstrap_synthetic: true,
    updated_at: '2026-12-08T02:00:00.000Z',
  };
}

function createSeedState() {
  const roles = [
    {
      role_id: 'MUZAKKI',
      role_name: 'Muzakki',
      description: 'Pemilik data pribadi, kontributor ZISWAF, dan pemegang hak kedaulatan data.',
    },
    {
      role_id: 'ADMIN_KEUANGAN',
      role_name: 'Admin Keuangan',
      description: 'Mencatat dan mengelola transaksi ZISWAF serta laporan agregat tanpa identitas pribadi.',
    },
    {
      role_id: 'ADMIN_VERIFIKASI',
      role_name: 'Admin Verifikasi',
      description: 'Mengajukan permintaan akses atribut tertentu berbasis persetujuan eksplisit.',
    },
    {
      role_id: 'AUDITOR_SYARIAH',
      role_name: 'Auditor Syariah',
      description: 'Memeriksa metadata audit dan kepatuhan prosedur privasi (hanya baca).',
    },
  ];

  const muzakkiId = '11111111-1111-4111-8111-111111111024';
  const muzakki19Id = '11111111-1111-4111-8111-111111111019';
  const muzakki62Id = '11111111-1111-4111-8111-111111111062';
  const muzakki105Id = '11111111-1111-4111-8111-111111111105';
  const muzakki79Id = '11111111-1111-4111-8111-111111111079';
  const keuanganId = '22222222-2222-4222-8222-222222222001';
  const verifikasiId = '33333333-3333-4333-8333-333333333001';
  const auditorId = '44444444-4444-4444-8444-444444444001';

  const defaultPassHash = hashPassword('amanah2026');

  const users = [
    {
      user_id: muzakkiId,
      account_code: 'MZ-024',
      username: 'mz_024',
      email: 'muzakki@contoh.id',
      masked_email: maskEmail('muzakki@contoh.id'),
      password_hash: defaultPassHash,
      role_id: 'MUZAKKI',
      role_label: 'Muzakki',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-15T08:00:00.000Z',
    },
    {
      user_id: muzakki19Id,
      account_code: 'MZ-019',
      username: 'mz_019',
      email: 'm19@contoh.id',
      masked_email: maskEmail('m19@contoh.id'),
      password_hash: defaultPassHash,
      role_id: 'MUZAKKI',
      role_label: 'Muzakki',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-10T08:00:00.000Z',
    },
    {
      user_id: muzakki62Id,
      account_code: 'MZ-062',
      username: 'mz_062',
      email: 'm62@contoh.id',
      masked_email: maskEmail('m62@contoh.id'),
      password_hash: defaultPassHash,
      role_id: 'MUZAKKI',
      role_label: 'Muzakki',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-12T08:00:00.000Z',
    },
    {
      user_id: muzakki105Id,
      account_code: 'MZ-105',
      username: 'mz_105',
      email: 'm105@contoh.id',
      masked_email: maskEmail('m105@contoh.id'),
      password_hash: defaultPassHash,
      role_id: 'MUZAKKI',
      role_label: 'Muzakki',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-14T08:00:00.000Z',
    },
    {
      user_id: muzakki79Id,
      account_code: 'MZ-079',
      username: 'mz_079',
      email: 'm79@contoh.id',
      masked_email: maskEmail('m79@contoh.id'),
      password_hash: defaultPassHash,
      role_id: 'MUZAKKI',
      role_label: 'Muzakki',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-16T08:00:00.000Z',
    },
    {
      user_id: keuanganId,
      account_code: 'ADM-KEU-01',
      username: 'admin_keuangan',
      email: 'keuangan@amanah.id',
      masked_email: maskEmail('keuangan@amanah.id'),
      password_hash: defaultPassHash,
      role_id: 'ADMIN_KEUANGAN',
      role_label: 'Admin Keuangan',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-01T08:00:00.000Z',
    },
    {
      user_id: verifikasiId,
      account_code: 'ADM-VER-01',
      username: 'admin_verifikasi',
      email: 'verifikasi@amanah.id',
      masked_email: maskEmail('verifikasi@amanah.id'),
      password_hash: defaultPassHash,
      role_id: 'ADMIN_VERIFIKASI',
      role_label: 'Admin Verifikasi',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-01T08:00:00.000Z',
    },
    {
      user_id: auditorId,
      account_code: 'AUD-SYA-01',
      username: 'auditor_syariah',
      email: 'auditor@amanah.id',
      masked_email: maskEmail('auditor@amanah.id'),
      password_hash: defaultPassHash,
      role_id: 'AUDITOR_SYARIAH',
      role_label: 'Auditor Syariah',
      public_key: null,
      account_status: 'ACTIVE',
      created_at: '2026-11-01T08:00:00.000Z',
    },
  ];

  // Tabel personal_info: Hanya menyimpan ciphertext, nonce, auth_tag, encrypted_session_key (TC-08)
  const personal_info = [
    {
      user_id: muzakkiId,
      ...buildInitialCipherEnvelope(),
    },
  ];

  // Tabel transactions: Menggunakan user_id & account_code pseudonim; TANPA nama/NIK/telepon (FR-10, TC-03)
  // Catatan: MZ-024 pada tampilan Muzakki memiliki 3 transaksi diterima (TRX-0042 Rp 850.000, TRX-0033 Rp 250.000, TRX-0027 Rp 150.000 = Rp 1.250.000),
  // sedangkan daftar Admin Keuangan menampilkan TRX-0043..TRX-0039 dan agregat periode Desember 2026 (Rp 125.500.000 · 184 transaksi).
  const transactions = [
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0043',
      user_id: muzakkiId,
      account_code: 'MZ-024',
      category: 'Zakat',
      amount: 500000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-08T08:15:00.000Z',
      display_date_short: '08 Des 2026',
      display_date_full: '08 Desember 2026 · 15.15 WIB',
      status: 'Tercatat',
      muzakki_status: 'Tercatat',
      include_in_muzakki_initial: false,
      created_at: '2026-12-08T08:15:00.000Z',
    },
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0042',
      user_id: muzakkiId,
      account_code: 'MZ-024',
      category: 'Zakat',
      amount: 850000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-07T09:40:00.000Z',
      display_date_short: '07 Des 2026',
      display_date_full: '07 Desember 2026 · 16.40 WIB',
      status: 'Tercatat',
      muzakki_status: 'Berhasil',
      include_in_muzakki_initial: true,
      created_at: '2026-12-07T09:40:00.000Z',
    },
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0041',
      user_id: muzakki62Id,
      account_code: 'MZ-062',
      category: 'Infak',
      amount: 400000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-06T07:20:00.000Z',
      display_date_short: '06 Des 2026',
      display_date_full: '06 Desember 2026 · 14.20 WIB',
      status: 'Tercatat',
      muzakki_status: 'Berhasil',
      include_in_muzakki_initial: true,
      created_at: '2026-12-06T07:20:00.000Z',
    },
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0040',
      user_id: muzakki105Id,
      account_code: 'MZ-105',
      category: 'Sedekah',
      amount: 250000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-05T06:10:00.000Z',
      display_date_short: '05 Des 2026',
      display_date_full: '05 Desember 2026 · 13.10 WIB',
      status: 'Tercatat',
      muzakki_status: 'Berhasil',
      include_in_muzakki_initial: true,
      created_at: '2026-12-05T06:10:00.000Z',
    },
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0039',
      user_id: muzakki79Id,
      account_code: 'MZ-079',
      category: 'Wakaf',
      amount: 2000000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-04T05:30:00.000Z',
      display_date_short: '04 Des 2026',
      display_date_full: '04 Desember 2026 · 12.30 WIB',
      status: 'Tercatat',
      muzakki_status: 'Berhasil',
      include_in_muzakki_initial: true,
      created_at: '2026-12-04T05:30:00.000Z',
    },
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0033',
      user_id: muzakkiId,
      account_code: 'MZ-024',
      category: 'Infak',
      amount: 250000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-03T04:15:00.000Z',
      display_date_short: '03 Des 2026',
      display_date_full: '03 Desember 2026 · 11.15 WIB',
      status: 'Tercatat',
      muzakki_status: 'Berhasil',
      include_in_muzakki_initial: true,
      created_at: '2026-12-03T04:15:00.000Z',
    },
    {
      trx_id: crypto.randomUUID(),
      reference_code: 'TRX-0027',
      user_id: muzakkiId,
      account_code: 'MZ-024',
      category: 'Sedekah',
      amount: 150000,
      payment_method: 'Transfer bank',
      transaction_date: '2026-12-01T03:00:00.000Z',
      display_date_short: '01 Des 2026',
      display_date_full: '01 Desember 2026 · 10.00 WIB',
      status: 'Tercatat',
      muzakki_status: 'Berhasil',
      include_in_muzakki_initial: true,
      created_at: '2026-12-01T03:00:00.000Z',
    },
  ];

  // Baseline agregat periode Desember 2026 sesuai desain Figma Admin Keuangan (184 transaksi · Rp 125.500.000)
  // Saat transaksi baru ditambahkan/diubah pada simulasi, agregat bertambah secara dinamis dari baseline ini.
  const aggregateBaseline = {
    Zakat: { amount: 82500000, count: 88 },
    Infak: { amount: 24000000, count: 45 },
    Sedekah: { amount: 12000000, count: 39 },
    Wakaf: { amount: 7000000, count: 12 },
    initialTrx42Amount: 850000,
  };

  const req025Id = '55555555-5555-4555-8555-555555555025';
  const req019Id = '55555555-5555-4555-8555-555555555019';

  const access_requests = [
    {
      request_id: req025Id,
      request_code: 'AKS-025',
      admin_id: verifikasiId,
      admin_role_label: 'Admin Verifikasi',
      requester_short: 'Verifikasi',
      user_id: muzakkiId,
      account_code: 'MZ-024',
      requested_fields: 'Nomor telepon',
      purpose: 'Verifikasi bukti kontribusi',
      status: 'Menunggu',
      relayed_ciphertext: null,
      relayed_nonce: null,
      relayed_auth_tag: null,
      relayed_wrapped_key: null,
      relayed_mode: null,
      requested_at: '2026-12-08T02:00:00.000Z',
      decided_at: null,
      expires_at: '2099-12-15T10:00:00.000Z',
      display_expires_short: 'Hingga 15 Des 2026',
      display_expires_full: '15 Des 2026 · 17.00 WIB',
    },
    {
      request_id: req019Id,
      request_code: 'AKS-019',
      admin_id: verifikasiId,
      admin_role_label: 'Admin Verifikasi',
      requester_short: 'Verifikasi',
      user_id: muzakki19Id,
      account_code: 'MZ-019',
      requested_fields: 'Alamat surel',
      purpose: 'Pembaruan kontak',
      status: 'Kedaluwarsa',
      relayed_ciphertext: null,
      relayed_nonce: null,
      relayed_auth_tag: null,
      relayed_wrapped_key: null,
      relayed_mode: null,
      requested_at: '2026-11-28T04:00:00.000Z',
      decided_at: '2026-11-28T05:10:00.000Z',
      expires_at: '2026-12-05T04:15:00.000Z',
      display_expires_short: 'Berakhir 05 Des 2026',
      display_expires_full: '05 Des 2026 · 11.15 WIB',
    },
  ];

  const data_consent = [
    {
      consent_id: crypto.randomUUID(),
      request_id: req019Id,
      request_code: 'AKS-019',
      user_id: muzakki19Id,
      purpose: 'Pembaruan kontak',
      fields_scope: 'Alamat surel',
      status: 'Kedaluwarsa',
      granted_at: '2026-11-28T05:10:00.000Z',
      revoked_at: null,
      expires_at: '2026-12-05T04:15:00.000Z',
    },
  ];

  const access_logs = [
    {
      log_id: crypto.randomUUID(),
      event_code: 'EVT-108',
      actor_id: auditorId,
      actor_role: 'AUDITOR_SYARIAH',
      actor_role_label: 'Audit',
      target_user_id: null,
      request_id: null,
      object_ref: 'RPT-012',
      action: 'Laporan diperiksa',
      data_type: 'AUDIT_REPORT',
      purpose: 'Pemeriksaan kepatuhan berkala',
      decision: 'DIIZINKAN',
      result_code: 'OK',
      timestamp: '2026-12-08T02:18:00.000Z',
      display_time: '08 Des 2026 · 09.18 WIB',
      display_ref: 'EVT-108 · RPT-012 · Audit',
    },
    {
      log_id: crypto.randomUUID(),
      event_code: 'EVT-107',
      actor_id: keuanganId,
      actor_role: 'ADMIN_KEUANGAN',
      actor_role_label: 'Keuangan',
      target_user_id: muzakkiId,
      request_id: null,
      object_ref: 'TRX-0042',
      action: 'Transaksi dicatat',
      data_type: 'TRANSACTION',
      purpose: 'Pencatatan kontribusi zakat',
      decision: 'TERCATAT',
      result_code: 'OK',
      timestamp: '2026-12-07T09:40:00.000Z',
      display_time: '07 Des 2026 · 16.40 WIB',
      display_ref: 'EVT-107 · TRX-0042 · Keuangan',
    },
    {
      log_id: crypto.randomUUID(),
      event_code: 'EVT-106',
      actor_id: verifikasiId,
      actor_role: 'ADMIN_VERIFIKASI',
      actor_role_label: 'Verifikasi',
      target_user_id: muzakki19Id,
      request_id: req019Id,
      object_ref: 'AKS-019',
      action: 'Izin kedaluwarsa',
      data_type: 'CONSENT_SCOPE',
      purpose: 'Pembaruan kontak',
      decision: 'KEDALUWARSA',
      result_code: 'EXPIRED',
      timestamp: '2026-12-05T04:15:00.000Z',
      display_time: '05 Des 2026 · 11.15 WIB',
      display_ref: 'EVT-106 · AKS-019 · Verifikasi',
    },
    {
      log_id: crypto.randomUUID(),
      event_code: 'EVT-105',
      actor_id: muzakki19Id,
      actor_role: 'MUZAKKI',
      actor_role_label: 'Muzakki',
      target_user_id: muzakki19Id,
      request_id: req019Id,
      object_ref: 'AKS-019',
      action: 'Persetujuan dicatat',
      data_type: 'CONSENT_DECISION',
      purpose: 'Pembaruan kontak',
      decision: 'DISETUJUI',
      result_code: 'OK',
      timestamp: '2026-11-28T05:10:00.000Z',
      display_time: '28 Nov 2026 · 12.10 WIB',
      display_ref: 'EVT-105 · AKS-019 · Muzakki',
    },
  ];

  const data_requests = [];

  return {
    roles,
    users,
    personal_info,
    transactions,
    aggregateBaseline,
    addedTransactionsDelta: [],
    access_requests,
    data_consent,
    access_logs,
    data_requests,
    sessions: new Map(),
    nextTrxNumber: 44,
    nextReqNumber: 26,
    nextEventNumber: 109,
    nextMuzakkiNumber: 106,
  };
}

let store = createSeedState();

function getStore() {
  return store;
}

function resetStore() {
  store = createSeedState();
  return store;
}

module.exports = {
  createSeedState,
  getStore,
  resetStore,
  maskEmail,
  buildInitialCipherEnvelope,
};
