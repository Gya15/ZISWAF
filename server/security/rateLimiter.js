const { readConfig } = require('../config');

// Penyimpanan status percobaan login gagal per kunci (IP dan IP+Email) — AUTH-03
const attemptBuckets = new Map();

function getClientIp(req) {
  if (process.env.VERCEL === '1') {
    const vercelIp =
      req?.headers?.['x-vercel-forwarded-for'] || req?.headers?.['x-real-ip'];
    if (vercelIp) {
      return String(vercelIp).split(',')[0].trim();
    }
  }
  const socketIp = req?.socket?.remoteAddress || '127.0.0.1';
  return String(socketIp);
}

function makeBucketKeys(req, email) {
  const ip = getClientIp(req);
  const cleanEmail = String(email || 'unknown').trim().toLowerCase() || 'unknown';
  return [`ip:${ip}|acct:${cleanEmail}`, `ip-global:${ip}`];
}

function checkLoginAllowed(req, email, now = Date.now()) {
  const cfg = readConfig();
  const keys = makeBucketKeys(req, email);

  for (const key of keys) {
    const isGlobalIp = key.startsWith('ip-global:');
    const maxAllowed = isGlobalIp ? cfg.LOGIN_MAX_ATTEMPTS * 3 : cfg.LOGIN_MAX_ATTEMPTS;
    const entry = attemptBuckets.get(key);
    if (!entry) continue;

    if (entry.lockedUntil && now < entry.lockedUntil) {
      const retryAfterSeconds = Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000));
      return {
        allowed: false,
        retryAfterSeconds,
      };
    }

    if (now - entry.windowStart > cfg.LOGIN_WINDOW_MS) {
      attemptBuckets.delete(key);
      continue;
    }

    if (entry.failures >= maxAllowed) {
      entry.lockedUntil = now + cfg.LOGIN_LOCKOUT_MS;
      const retryAfterSeconds = Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000));
      return {
        allowed: false,
        retryAfterSeconds,
      };
    }
  }

  return { allowed: true, retryAfterSeconds: 0 };
}

function recordLoginFailure(req, email, now = Date.now()) {
  const cfg = readConfig();
  const keys = makeBucketKeys(req, email);

  for (const key of keys) {
    const isGlobalIp = key.startsWith('ip-global:');
    const maxAllowed = isGlobalIp ? cfg.LOGIN_MAX_ATTEMPTS * 3 : cfg.LOGIN_MAX_ATTEMPTS;
    let entry = attemptBuckets.get(key);

    if (!entry || now - entry.windowStart > cfg.LOGIN_WINDOW_MS) {
      entry = {
        failures: 0,
        windowStart: now,
        lockedUntil: 0,
      };
    }

    entry.failures += 1;
    if (entry.failures >= maxAllowed) {
      entry.lockedUntil = now + cfg.LOGIN_LOCKOUT_MS;
    }
    attemptBuckets.set(key, entry);
  }
}

function clearLoginFailures(req, email) {
  const [accountKey] = makeBucketKeys(req, email);
  attemptBuckets.delete(accountKey);
}

function resetLoginRateLimiter() {
  attemptBuckets.clear();
}

module.exports = {
  checkLoginAllowed,
  recordLoginFailure,
  clearLoginFailures,
  resetLoginRateLimiter,
};
