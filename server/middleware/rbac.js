const repo = require('../db/repository');

const ROLE_SHORT_LABELS = {
  MUZAKKI: 'Muzakki',
  ADMIN_KEUANGAN: 'Keuangan',
  ADMIN_VERIFIKASI: 'Verifikasi',
  AUDITOR_SYARIAH: 'Audit',
};

function extractBearerToken(req) {
  const authHeader = req.headers['authorization'] || '';
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

async function authenticateSession(req) {
  const token = extractBearerToken(req);
  if (!token) return null;
  return repo.getSessionUser(token);
}

async function requireRole(req, allowedRoles, objectRef = 'RBAC-ENDPOINT') {
  const auth = await authenticateSession(req);
  if (!auth) {
    await repo.insertAuditLog({
      actorRole: 'ANONYMOUS',
      actorRoleLabel: 'Anonim',
      objectRef,
      action: 'Akses tanpa sesi ditolak',
      dataType: 'AUTH_CHECK',
      decision: 'DITOLAK',
      resultCode: 'UNAUTHORIZED_401',
    });
    return {
      ok: false,
      status: 401,
      error: 'Sesi autentikasi tidak valid atau telah berakhir.',
    };
  }

  if (!allowedRoles.includes(auth.user.role_id)) {
    await repo.insertAuditLog({
      actorId: auth.user.user_id,
      actorRole: auth.user.role_id,
      actorRoleLabel: ROLE_SHORT_LABELS[auth.user.role_id] || auth.user.role_label,
      objectRef,
      action: 'Akses lintas peran ditolak',
      dataType: 'RBAC_POLICY',
      decision: 'DITOLAK',
      resultCode: 'FORBIDDEN_403',
    });
    return {
      ok: false,
      status: 403,
      error: 'Akses ditolak: peran Anda tidak memiliki kewenangan untuk operasi ini (Prinsip Least Privilege).',
    };
  }

  return { ok: true, user: auth.user, token: auth.token };
}

module.exports = {
  authenticateSession,
  requireRole,
  ROLE_SHORT_LABELS,
};
