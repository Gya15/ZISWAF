// ============================================================================
// Modul Kriptografi Sisi Klien (Web Crypto API — Bab 7.1 & 7.2 Proposal + Perbaikan SEC-03)
// Algoritma: AES-256-GCM (enkripsi atribut identitas) + RSA-OAEP-2048 SHA-256 (pembungkus kunci sesi)
// Penyimpanan Kunci (SEC-03): Objek CryptoKey non-extractable (extractable: false) disimpan
// langsung di IndexedDB (Structured Clone) sehingga private key TIDAK PERNAH diekspor ke JWK/teks,
// TIDAK PERNAH masuk ke localStorage, dan TIDAK PERNAH dikirim ke backend.
// ============================================================================

const LEGACY_LOCALSTORAGE_PREFIX = 'amanah_zk_keyring_v1_';
const IDB_NAME = 'amanah_secure_keystore_v2';
const IDB_STORE = 'device_keys';
const IDB_VERSION = 1;
const KEY_VERSION = 'v1-aes256gcm-rsaoaep2048';

// Fallback memori sementara jika IndexedDB diblokir oleh kebijakan peramban (tidak pernah memakai localStorage)
const ephemeralMemoryKeystore = new Map();

function purgeLegacyLocalStorageKeys() {
  try {
    const toRemove = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith(LEGACY_LOCALSTORAGE_PREFIX)) {
        toRemove.push(k);
      }
    }
    toRemove.forEach((k) => localStorage.removeItem(k));
  } catch {
    // Abaikan jika akses storage dibatasi
  }
}

function openKeystoreDb() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      return reject(new Error('IndexedDB tidak didukung di lingkungan ini.'));
    }
    const req = window.indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE, { keyPath: 'actorKey' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('Gagal membuka IndexedDB keystore.'));
  });
}

async function idbGetKeyRecord(actorKey) {
  try {
    const db = await openKeystoreDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const store = tx.objectStore(IDB_STORE);
      const getReq = store.get(actorKey);
      getReq.onsuccess = () => {
        db.close();
        resolve(getReq.result || null);
      };
      getReq.onerror = () => {
        db.close();
        reject(getReq.error);
      };
    });
  } catch {
    return ephemeralMemoryKeystore.get(actorKey) || null;
  }
}

async function idbPutKeyRecord(record) {
  try {
    const db = await openKeystoreDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      const store = tx.objectStore(IDB_STORE);
      store.put(record);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  } catch {
    ephemeralMemoryKeystore.set(record.actorKey, record);
  }
}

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
  purgeLegacyLocalStorageKeys();

  const cached = await idbGetKeyRecord(actorKey);
  if (
    cached &&
    cached.publicKey &&
    cached.privateKey &&
    cached.privateKey.extractable === false &&
    cached.publicJwk
  ) {
    const fingerprint = await computePublicKeyFingerprint(cached.publicJwk);
    return {
      publicKey: cached.publicKey,
      privateKey: cached.privateKey,
      privateKeyExtractable: cached.privateKey.extractable,
      publicJwkString: JSON.stringify(cached.publicJwk),
      fingerprint,
      storageBackend: 'IndexedDB (Non-Extractable CryptoKey)',
    };
  }

  // SEC-03: extractable = false sejak pembuatan kunci!
  // Sesuai spesifikasi W3C Web Crypto API, publicKey tetap dapat diekspor,
  // sedangkan privateKey terkunci permanen (extractable === false) dan tidak dapat dibaca nilainya oleh JS.
  const pair = await window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    false,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );

  const publicJwk = await window.crypto.subtle.exportKey('jwk', pair.publicKey);
  const fingerprint = await computePublicKeyFingerprint(publicJwk);

  await idbPutKeyRecord({
    actorKey,
    createdAt: new Date().toISOString(),
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
  });

  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    privateKeyExtractable: pair.privateKey.extractable,
    publicJwkString: JSON.stringify(publicJwk),
    fingerprint,
    storageBackend: 'IndexedDB (Non-Extractable CryptoKey)',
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
  const aesKey = await window.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );

  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(plainObject));

  const cipherWithTag = new Uint8Array(
    await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aesKey,
      encoded
    )
  );

  const cipherBody = cipherWithTag.slice(0, cipherWithTag.length - 16);
  const authTag = cipherWithTag.slice(cipherWithTag.length - 16);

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

export async function clearAllDemoKeyrings() {
  purgeLegacyLocalStorageKeys();
  ephemeralMemoryKeystore.clear();
  try {
    const db = await openKeystoreDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).clear();
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  } catch {
    // Abaikan jika IndexedDB tidak tersedia
  }
}
