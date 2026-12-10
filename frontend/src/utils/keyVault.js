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

function normalizeRecordIdSet(ownedRecordIds) {
  if (!ownedRecordIds) {
    return null;
  }
  if (ownedRecordIds instanceof Set) {
    return ownedRecordIds;
  }
  if (Array.isArray(ownedRecordIds)) {
    return new Set(ownedRecordIds);
  }
  return null;
}

function belongsToUser(item, ownerId = null, ownedRecordIds = null) {
  if (!ownerId && !ownedRecordIds) {
    return true;
  }
  const idSet = normalizeRecordIdSet(ownedRecordIds);
  if (item.owner_id) {
    if (!ownerId || item.owner_id !== ownerId) {
      return false;
    }
    return idSet ? idSet.has(item.record_id) : true;
  }
  if (idSet) {
    return idSet.has(item.record_id);
  }
  return false;
}

function resolveDoctorStoreKeyId(doctorId = null) {
  return doctorId ? `doctor_${doctorId}` : 'active_doctor_key';
}

export async function generateAndStoreDoctorKeys(doctorId = null, beforePersist = null) {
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

  // Register the public key first (if a callback is supplied) so that a failed
  // registration never overwrites the existing non-extractable private key.
  let registration = null;
  if (typeof beforePersist === 'function') {
    registration = await beforePersist(spkiB64, fingerprint);
  }

  const db = await openVaultDb();
  const keyId = resolveDoctorStoreKeyId(doctorId);
  await new Promise((resolve, reject) => {
    const tx = db.transaction(RSA_STORE_NAME, 'readwrite');
    const store = tx.objectStore(RSA_STORE_NAME);
    const item = {
      id: keyId,
      doctor_id: doctorId || null,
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
    fingerprint: fingerprint,
    registration
  };
}

async function getDoctorRecordEntry(doctorId = null, expectedFingerprint = null) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RSA_STORE_NAME, 'readonly');
    const store = tx.objectStore(RSA_STORE_NAME);
    const scopedId = resolveDoctorStoreKeyId(doctorId);
    const req = store.get(scopedId);

    req.onsuccess = () => {
      if (req.result) {
        if (expectedFingerprint && req.result.fingerprint && req.result.fingerprint !== expectedFingerprint) {
          resolve(null);
          return;
        }
        resolve(req.result);
        return;
      }
      if (!doctorId) {
        resolve(null);
        return;
      }
      const fallbackReq = store.get('active_doctor_key');
      fallbackReq.onsuccess = () => {
        const legacy = fallbackReq.result;
        if (!legacy) {
          resolve(null);
          return;
        }
        if (legacy.doctor_id && legacy.doctor_id !== doctorId) {
          resolve(null);
          return;
        }
        if (expectedFingerprint && legacy.fingerprint === expectedFingerprint) {
          resolve(legacy);
          return;
        }
        resolve(null);
      };
      fallbackReq.onerror = () => reject(fallbackReq.error);
    };

    req.onerror = () => reject(req.error);
  });
}

export async function getDoctorPrivateKey(doctorId = null, expectedFingerprint = null) {
  const entry = await getDoctorRecordEntry(doctorId, expectedFingerprint);
  return entry && entry.privateKey ? entry.privateKey : null;
}

export async function getDoctorPublicKeyInfo(doctorId = null, expectedFingerprint = null) {
  const entry = await getDoctorRecordEntry(doctorId, expectedFingerprint);
  if (!entry) {
    return null;
  }
  return {
    spkiBase64: entry.spki_b64,
    fingerprint: entry.fingerprint,
    createdAt: entry.created_at
  };
}

export async function hasDoctorKey(doctorId = null, expectedFingerprint = null) {
  const key = await getDoctorPrivateKey(doctorId, expectedFingerprint);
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

export async function storeRecordKey(recordId, cryptoKey, ownerId = null) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const item = {
      record_id: recordId,
      owner_id: ownerId || null,
      key: cryptoKey,
      created_at: new Date().toISOString()
    };
    const req = store.put(item);
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });
}

export async function getRecordKey(recordId, ownerId = null) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(recordId);

    req.onsuccess = async () => {
      const item = req.result;
      if (!item) {
        resolve(null);
        return;
      }
      if (ownerId && item.owner_id && item.owner_id !== ownerId) {
        resolve(null);
        return;
      }
      if (item.key) {
        resolve(item.key);
        return;
      }
      if (!item.key_b64) {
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

export async function listRecordKeys(ownerId = null, ownedRecordIds = null) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.getAll();

    req.onsuccess = () => {
      const items = (req.result || []).filter((item) => belongsToUser(item, ownerId, ownedRecordIds));
      resolve(items.map((item) => ({
        record_id: item.record_id,
        created_at: item.created_at
      })));
    };

    req.onerror = () => reject(req.error);
  });
}

export async function getKeyVaultCount(ownerId = null, ownedRecordIds = null) {
  if (!ownerId && !ownedRecordIds) {
    const db = await openVaultDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.count();

      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  const scopedKeys = await listRecordKeys(ownerId, ownedRecordIds);
  return scopedKeys.length;
}

export async function exportAllRecordKeys(ownerId = null, ownedRecordIds = null) {
  const db = await openVaultDb();
  const items = await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });

  const scopedItems = items.filter((item) => belongsToUser(item, ownerId, ownedRecordIds));
  const keyMap = {};
  for (const item of scopedItems) {
    if (item.key) {
      const rawBuffer = await exportRawKey(item.key);
      keyMap[item.record_id] = uint8ArrayToBase64(new Uint8Array(rawBuffer));
    } else if (item.key_b64) {
      keyMap[item.record_id] = item.key_b64;
    }
  }
  return keyMap;
}

export async function importAllRecordKeys(keyMap, ownerId = null) {
  if (!keyMap || typeof keyMap !== 'object') {
    throw new Error('Invalid key map supplied for vault import.');
  }

  const importedEntries = [];
  for (const [recordId, keyB64] of Object.entries(keyMap)) {
    if (!recordId || !keyB64) continue;
    const rawBytes = base64ToUint8Array(keyB64);
    const cryptoKey = await importRawKey(rawBytes);
    importedEntries.push({
      record_id: recordId,
      owner_id: ownerId || null,
      key: cryptoKey,
      created_at: new Date().toISOString()
    });
  }

  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);

    for (const entry of importedEntries) {
      if (!entry.owner_id) {
        const existingReq = store.get(entry.record_id);
        existingReq.onsuccess = () => {
          const existing = existingReq.result;
          store.put({
            ...entry,
            owner_id: existing?.owner_id || null
          });
        };
      } else {
        store.put(entry);
      }
    }

    tx.oncomplete = () => resolve(importedEntries.length);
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

export async function clearKeyVault(ownerId = null, ownedRecordIds = null) {
  const db = await openVaultDb();
  if (!ownerId && !ownedRecordIds) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      const req = store.clear();
      req.onsuccess = () => resolve(true);
      req.onerror = () => reject(req.error);
    });
  }

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const getAllReq = store.getAll();

    getAllReq.onsuccess = () => {
      const items = getAllReq.result || [];
      for (const item of items) {
        if (belongsToUser(item, ownerId, ownedRecordIds)) {
          store.delete(item.record_id);
        }
      }
    };

    tx.oncomplete = () => resolve(true);
    tx.onerror = () => reject(tx.error);
  });
}
