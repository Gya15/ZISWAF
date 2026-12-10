let sessionToken = sessionStorage.getItem('amanah_session_token') || null;

export function setSessionToken(token) {
  sessionToken = token;
  if (token) {
    sessionStorage.setItem('amanah_session_token', token);
  } else {
    sessionStorage.removeItem('amanah_session_token');
  }
}

export function getSessionToken() {
  return sessionToken;
}

export async function apiRequest(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (sessionToken) {
    headers['Authorization'] = `Bearer ${sessionToken}`;
  }

  const res = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({ ok: false, error: 'Respons server tidak valid.' }));
  return { status: res.status, ok: res.ok && data.ok !== false, data };
}
