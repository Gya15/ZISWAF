const crypto = require('crypto');

// AUD-02: Daftar whitelist ketat properti metadata yang diizinkan pada audit log
const ALLOWED_AUDIT_PARAM_KEYS = new Set([
  'eventCode',
  'actorId',
  'actorRole',
  'actorRoleLabel',
  'targetUserId',
  'requestId',
  'objectRef',
  'action',
  'dataType',
  'purpose',
  'decision',
  'resultCode',
  'timestamp',
  'displayTime',
]);

// Kata kunci atribut sensitif (dicocokkan secara case-insensitive pada nama field yang dinormalisasi)
const FORBIDDEN_KEY_TOKENS = [
  'name',
  'nama',
  'fullname',
  'nik',
  'ktp',
  'identitas',
  'identity',
  'phone',
  'telepon',
  'telp',
  'handphone',
  'mobile',
  'whatsapp',
  'email',
  'surel',
  'address',
  'alamat',
  'domisili',
  'kota',
  'city',
  'birth',
  'lahir',
  'password',
  'sandi',
  'secret',
  'token',
  'privatekey',
  'plaintext',
  'payload',
  'ciphertext',
  'npwp',
  'ssn',
  'rekening',
  'bankaccount',
];

// Pola nilai sensitif (DLP regex) untuk mendeteksi PII / kredensial di dalam isi string metadata
const VALUE_PII_PATTERNS = [
  {
    label: 'alamat surel',
    regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
  },
  {
    label: 'nomor telepon',
    regex: /(?:\+62|62|0)[\s.-]*8[1-9](?:[\s.-]*\d){6,12}\b/,
  },
  {
    label: 'nomor identitas/rekening (12-16 digit)',
    regex: /\b\d{12,16}\b/,
  },
  {
    label: 'hash/token rahasia kriptografi',
    regex: /scrypt\$|Bearer\s+[A-Za-z0-9\-_]+|"kty"\s*:\s*"RSA"|"d"\s*:\s*"[A-Za-z0-9\-_]{16,}"/i,
  },
];

// Field UUID teknis yang dikecualikan dari pemeriksaan pola angka panjang
const TECHNICAL_ID_KEYS = new Set(['actorId', 'targetUserId', 'requestId', 'timestamp']);

const MONTHS_SHORT_ID = [
  'Jan', 'Feb', 'Mar', 'Apr', 'Mei', 'Jun',
  'Jul', 'Agu', 'Sep', 'Okt', 'Nov', 'Des',
];

function formatWibDisplay(dateInput = new Date()) {
  const d = dateInput instanceof Date ? dateInput : new Date(dateInput);
  const utcMs = d.getTime() + d.getTimezoneOffset() * 60000;
  const wib = new Date(utcMs + 7 * 3600000);
  const day = String(wib.getDate()).padStart(2, '0');
  const month = MONTHS_SHORT_ID[wib.getMonth()];
  const year = wib.getFullYear();
  const hours = String(wib.getHours()).padStart(2, '0');
  const mins = String(wib.getMinutes()).padStart(2, '0');
  return `${day} ${month} ${year} · ${hours}.${mins} WIB`;
}

function normalizeKeyName(key) {
  return String(key || '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
}

function inspectKeyAndValueRecursive(obj, isRoot = false) {
  if (obj === null || obj === undefined) return;

  if (Array.isArray(obj)) {
    for (const item of obj) {
      inspectKeyAndValueRecursive(item, false);
    }
    return;
  }

  if (typeof obj === 'object') {
    for (const [key, val] of Object.entries(obj)) {
      const normalized = normalizeKeyName(key);

      for (const token of FORBIDDEN_KEY_TOKENS) {
        if (normalized === token || normalized.includes(token)) {
          throw new Error(
            `Pelanggaran NFR-06/FR-18 (AUD-02): Field '${key}' terdeteksi sebagai atribut pribadi/rahasia dan dilarang masuk ke audit log.`
          );
        }
      }

      if (isRoot && !ALLOWED_AUDIT_PARAM_KEYS.has(key)) {
        throw new Error(
          `Pelanggaran NFR-06/FR-18 (AUD-02): Field '${key}' bukan metadata audit yang diizinkan.`
        );
      }

      if (typeof val === 'string' && !TECHNICAL_ID_KEYS.has(key)) {
        for (const rule of VALUE_PII_PATTERNS) {
          if (rule.regex.test(val)) {
            throw new Error(
              `Pelanggaran NFR-06/FR-18 (AUD-02): Nilai pada field '${key}' terdeteksi mengandung pola ${rule.label}.`
            );
          }
        }
      } else if (typeof val === 'object' && val !== null) {
        inspectKeyAndValueRecursive(val, false);
      }
    }
  }
}

function assertNoPlaintextIdentity(payload) {
  if (!payload || typeof payload !== 'object') return;
  inspectKeyAndValueRecursive(payload, true);
}

function recordAuditEvent(store, params) {
  assertNoPlaintextIdentity(params);

  const nextNum = store.nextEventNumber++;
  const eventCode = params.eventCode || `EVT-${nextNum}`;
  const nowIso = params.timestamp || new Date().toISOString();
  const displayTime = params.displayTime || formatWibDisplay(new Date(nowIso));
  const actorRoleLabel = params.actorRoleLabel || 'Sistem';
  const objectRef = params.objectRef || 'SYS-001';

  const entry = {
    log_id: crypto.randomUUID(),
    event_code: eventCode,
    actor_id: params.actorId || null,
    actor_role: params.actorRole || 'SYSTEM',
    actor_role_label: actorRoleLabel,
    target_user_id: params.targetUserId || null,
    request_id: params.requestId || null,
    object_ref: objectRef,
    action: params.action,
    data_type: params.dataType || 'METADATA',
    purpose: params.purpose || '-',
    decision: params.decision || 'DICATAT',
    result_code: params.resultCode || 'OK',
    timestamp: nowIso,
    display_time: displayTime,
    display_ref: `${eventCode} · ${objectRef} · ${actorRoleLabel}`,
  };

  store.access_logs.unshift(entry);
  return entry;
}

module.exports = {
  recordAuditEvent,
  assertNoPlaintextIdentity,
  formatWibDisplay,
};
