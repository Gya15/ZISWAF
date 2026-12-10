// ============================================================================
// Modul Kriptografi Sisi Klien (Web Crypto API — Bab 7.1 & 7.2 Proposal)
// Algoritma: AES-256-GCM (enkripsi atribut identitas) + RSA-OAEP-2048 SHA-256 (pembungkus kunci sesi)
// Prinsip Zero-Knowledge: Private key perangkat TIDAK PERNAH dikirim ke backend.
// ============================================================================

const STORAGE_PREFIX = 'amanah_zk_keyring_v1_';
const KEY_VERSION = 'v1-aes256gcm-rsaoaep2048';

function bytesToBase64(bytes) {
  let binary = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.byteLength; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function computePublicKeyFingerprint(publicJwk) {
  const raw = new TextEncoder().encode(publicJwk.n || '');
  const digest = await window.crypto.subtle.digest('SHA-256', raw);
  const hex = Array.from(new Uint8Array(digest).slice(0, 8))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(':');
  return hex.toUpperCase();
}

export async function ensureDeviceKeyPair(actorKey) {
  const storageKey = `${STORAGE_PREFIX}${actorKey}`;
  const cachedRaw = localStorage.getItem(storageKey);

  if (cachedRaw) {
    try {
      const parsed = JSON.parse(cachedRaw);
      const publicKey = await window.crypto.subtle.importKey(
        'jwk',
        parsed.publicJwk,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        true,
        ['encrypt', 'wrapKey']
      );
      const privateKey = await window.crypto.subtle.importKey(
        'jwk',
        parsed.privateJwk,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['decrypt', 'unwrapKey']
      );
      const fingerprint = await computePublicKeyFingerprint(parsed.publicJwk);
      return {
        publicKey,
        privateKey,
        publicJwkString: JSON.stringify(parsed.publicJwk),
        fingerprint,
      };
    } catch {
      localStorage.removeItem(storageKey);
    }
  }

  const pair = await window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );

  const publicJwk = await window.crypto.subtle.exportKey('jwk', pair.publicKey);
  const privateJwk = await window.crypto.subtle.exportKey('jwk', pair.privateKey);

  localStorage.setItem(
    storageKey,
    JSON.stringify({
      createdAt: new Date().toISOString(),
      publicJwk,
      privateJwk,
    })
  );

  // Re-import private key non-extractable di memori runtime
  const nonExtractablePrivate = await window.crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt', 'unwrapKey']
  );

  const fingerprint = await computePublicKeyFingerprint(publicJwk);

  return {
    publicKey: pair.publicKey,
    privateKey: nonExtractablePrivate,
    publicJwkString: JSON.stringify(publicJwk),
    fingerprint,
  };
}

export async function importRecipientPublicKey(publicJwkString) {
  const jwk = JSON.parse(publicJwkString);
  return window.crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    true,
    ['encrypt', 'wrapKey']
  );
}

export async function encryptPayloadForPublicKey(plainObject, recipientPublicKey) {
  // 1. Buat session key AES-256-GCM unik
  const aesKey = await window.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );

  // 2. Buat nonce/IV unik 96-bit (12 byte)
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(plainObject));

  // 3. Enkripsi dengan AES-256-GCM (Web Crypto menggabungkan 16-byte authentication tag di akhir output)
  const cipherWithTag = new Uint8Array(
    await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aesKey,
      encoded
    )
  );

  const cipherBody = cipherWithTag.slice(0, cipherWithTag.length - 16);
  const authTag = cipherWithTag.slice(cipherWithTag.length - 16);

  // 4. Bungkus (wrap) session key AES menggunakan public key RSA-OAEP penerima
  const rawAes = await window.crypto.subtle.exportKey('raw', aesKey);
  const wrappedKey = await window.crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    recipientPublicKey,
    rawAes
  );

  return {
    encrypted_payload: bytesToBase64(cipherBody),
    nonce: bytesToBase64(iv),
    auth_tag: bytesToBase64(authTag),
    encrypted_session_key: bytesToBase64(wrappedKey),
    key_version: KEY_VERSION,
  };
}

export async function decryptEnvelopeWithPrivateKey(envelope, recipientPrivateKey) {
  const cipherBody = base64ToBytes(envelope.encrypted_payload || envelope.ciphertext);
  const authTag = base64ToBytes(envelope.auth_tag);
  const iv = base64ToBytes(envelope.nonce);
  const wrappedKey = base64ToBytes(envelope.encrypted_session_key || envelope.wrapped_key);

  // 1. Buka bungkusan session key AES menggunakan private key RSA-OAEP lokal
  const rawAes = await window.crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    recipientPrivateKey,
    wrappedKey
  );

  const aesKey = await window.crypto.subtle.importKey(
    'raw',
    rawAes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  // 2. Gabungkan kembali ciphertext + 128-bit authentication tag untuk verifikasi integritas AES-GCM
  const combined = new Uint8Array(cipherBody.length + authTag.length);
  combined.set(cipherBody, 0);
  combined.set(authTag, cipherBody.length);

  const plainBuffer = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    combined
  );

  const text = new TextDecoder().decode(plainBuffer);
  return JSON.parse(text);
}

export function clearAllDemoKeyrings() {
  const toRemove = [];
  for (let i = 0; i < localStorage.length; i++) {
    const k = localStorage.key(i);
    if (k && k.startsWith(STORAGE_PREFIX)) {
      toRemove.push(k);
    }
  }
  toRemove.forEach((k) => localStorage.removeItem(k));
}
