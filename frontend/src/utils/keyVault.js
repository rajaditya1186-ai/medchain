import { exportRawKey, importRawKey, uint8ArrayToBase64, base64ToUint8Array, sha256Hex } from './crypto';

const DB_NAME = 'medchain_vault';
const DB_VERSION = 2;
const STORE_NAME = 'record_keys';
const RSA_STORE_NAME = 'doctor_rsa_keys';

function openVaultDb() {
  return new Promise((resolve, reject) => {
    const request = window.indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'record_id' });
      }
      if (!db.objectStoreNames.contains(RSA_STORE_NAME)) {
        db.createObjectStore(RSA_STORE_NAME, { keyPath: 'id' });
      }
    };

    request.onsuccess = (event) => {
      resolve(event.target.result);
    };

    request.onerror = (event) => {
      reject(event.target.error);
    };
  });
}

export async function generateAndStoreDoctorKeys() {
  const keyPair = await window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256'
    },
    false,
    ['unwrapKey', 'decrypt']
  );

  const spkiBuffer = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
  const spkiBytes = new Uint8Array(spkiBuffer);
  const spkiB64 = uint8ArrayToBase64(spkiBytes);
  const fingerprint = await sha256Hex(spkiBytes);

  const db = await openVaultDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction(RSA_STORE_NAME, 'readwrite');
    const store = tx.objectStore(RSA_STORE_NAME);
    const item = {
      id: 'active_doctor_key',
      privateKey: keyPair.privateKey,
      spki_b64: spkiB64,
      fingerprint: fingerprint,
      created_at: new Date().toISOString()
    };
    const req = store.put(item);
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });

  return {
    spkiBase64: spkiB64,
    fingerprint: fingerprint
  };
}

export async function getDoctorPrivateKey() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RSA_STORE_NAME, 'readonly');
    const store = tx.objectStore(RSA_STORE_NAME);
    const req = store.get('active_doctor_key');
    req.onsuccess = () => {
      if (req.result && req.result.privateKey) {
        resolve(req.result.privateKey);
      } else {
        resolve(null);
      }
    };
    req.onerror = () => reject(req.error);
  });
}

export async function getDoctorPublicKeyInfo() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RSA_STORE_NAME, 'readonly');
    const store = tx.objectStore(RSA_STORE_NAME);
    const req = store.get('active_doctor_key');
    req.onsuccess = () => {
      if (req.result) {
        resolve({
          spkiBase64: req.result.spki_b64,
          fingerprint: req.result.fingerprint,
          createdAt: req.result.created_at
        });
      } else {
        resolve(null);
      }
    };
    req.onerror = () => reject(req.error);
  });
}

export async function hasDoctorKey() {
  const key = await getDoctorPrivateKey();
  return !!key;
}

export async function unwrapRecordKey(wrappedKeyBase64, rsaPrivateKey) {
  const wrappedBytes = base64ToUint8Array(wrappedKeyBase64);
  return await window.crypto.subtle.unwrapKey(
    'raw',
    wrappedBytes,
    rsaPrivateKey,
    {
      name: 'RSA-OAEP'
    },
    {
      name: 'AES-GCM',
      length: 256
    },
    true,
    ['decrypt']
  );
}

export async function storeRecordKey(recordId, cryptoKey) {
  const db = await openVaultDb();
  const rawBuffer = await exportRawKey(cryptoKey);
  const rawBytes = new Uint8Array(rawBuffer);
  const base64Key = uint8ArrayToBase64(rawBytes);

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const item = {
      record_id: recordId,
      key_b64: base64Key,
      created_at: new Date().toISOString()
    };
    const req = store.put(item);
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });
}

export async function getRecordKey(recordId) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(recordId);

    req.onsuccess = async () => {
      const item = req.result;
      if (!item || !item.key_b64) {
        resolve(null);
        return;
      }
      try {
        const rawBytes = base64ToUint8Array(item.key_b64);
        const cryptoKey = await importRawKey(rawBytes);
        resolve(cryptoKey);
      } catch (err) {
        reject(err);
      }
    };

    req.onerror = () => reject(req.error);
  });
}

export async function listRecordKeys() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.getAll();

    req.onsuccess = () => {
      const items = req.result || [];
      resolve(items.map(item => ({
        record_id: item.record_id,
        created_at: item.created_at
      })));
    };

    req.onerror = () => reject(req.error);
  });
}

export async function getKeyVaultCount() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.count();

    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function exportAllRecordKeys() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.getAll();

    req.onsuccess = () => {
      const items = req.result || [];
      const keyMap = {};
      for (const item of items) {
        keyMap[item.record_id] = item.key_b64;
      }
      resolve(keyMap);
    };

    req.onerror = () => reject(req.error);
  });
}

export async function importAllRecordKeys(keyMap) {
  if (!keyMap || typeof keyMap !== 'object') {
    throw new Error('Invalid key map supplied for vault import.');
  }

  const db = await openVaultDb();
  const entries = Object.entries(keyMap);

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);

    for (const [recordId, keyB64] of entries) {
      if (!recordId || !keyB64) continue;
      store.put({
        record_id: recordId,
        key_b64: keyB64,
        created_at: new Date().toISOString()
      });
    }

    tx.oncomplete = () => resolve(entries.length);
    tx.onerror = () => reject(tx.error);
  });
}

export async function removeRecordKey(recordId) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.delete(recordId);
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });
}

export async function clearKeyVault() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.clear();
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });
}
