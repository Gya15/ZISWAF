const crypto = require('crypto');

const FORBIDDEN_PII_KEYS = [
  'name',
  'nama',
  'nik',
  'phone',
  'telepon',
  'address',
  'alamat',
  'email',
  'surel',
  'password',
  'plaintext',
  'private_key',
  'privateKey',
];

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

function assertNoPlaintextIdentity(payload) {
  if (!payload || typeof payload !== 'object') return;
  for (const key of Object.keys(payload)) {
    if (FORBIDDEN_PII_KEYS.includes(key)) {
      throw new Error(`Pelanggaran NFR-06/FR-18: Atribut sensitif '${key}' dilarang masuk ke audit log.`);
    }
  }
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
