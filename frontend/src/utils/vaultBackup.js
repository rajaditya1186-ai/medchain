import { uint8ArrayToBase64, base64ToUint8Array } from './crypto';
import { exportAllRecordKeys, importAllRecordKeys } from './keyVault';

const VAULT_FORMAT = 'medchain-vault-v1';
const PBKDF2_ITERATIONS = 310000;
const VAULT_AAD = new TextEncoder().encode(VAULT_FORMAT);

async function deriveVaultKey(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const passphraseKey = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return await window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    passphraseKey,
    {
      name: 'AES-GCM',
      length: 256
    },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function exportVaultBackup(passphrase, options = {}) {
  if (!passphrase || typeof passphrase !== 'string' || passphrase.length < 8) {
    throw new Error('Vault backup passphrase must be at least 8 characters.');
  }

  const { ownerId = null, ownedRecordIds = null } = options;
  const keyMap = await exportAllRecordKeys(ownerId, ownedRecordIds);
  const keyCount = Object.keys(keyMap).length;
  const jsonBytes = new TextEncoder().encode(JSON.stringify(keyMap));

  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));

  const derivedKey = await deriveVaultKey(passphrase, salt);

  const ciphertextBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: VAULT_AAD,
      tagLength: 128
    },
    derivedKey,
    jsonBytes
  );

  const backupPackage = {
    format: VAULT_FORMAT,
    kdf: 'PBKDF2-SHA-256',
    iterations: PBKDF2_ITERATIONS,
    salt: uint8ArrayToBase64(salt),
    iv: uint8ArrayToBase64(iv),
    ciphertext: uint8ArrayToBase64(new Uint8Array(ciphertextBuffer)),
    key_count: keyCount,
    exported_at: new Date().toISOString()
  };

  return backupPackage;
}

export async function restoreVaultBackup(backupPackageOrString, passphrase, options = {}) {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required to restore the vault backup.');
  }

  let pkg = backupPackageOrString;
  if (typeof pkg === 'string') {
    try {
      pkg = JSON.parse(pkg);
    } catch (err) {
      throw new Error('Corrupted vault backup file: Invalid JSON structure.');
    }
  }

  if (!pkg || pkg.format !== VAULT_FORMAT) {
    throw new Error(`Unsupported vault backup format '${pkg?.format || 'unknown'}'. Expected '${VAULT_FORMAT}'.`);
  }

  if (!pkg.salt || !pkg.iv || !pkg.ciphertext) {
    throw new Error('Incomplete vault backup package: missing salt, iv, or ciphertext.');
  }

  const salt = base64ToUint8Array(pkg.salt);
  const iv = base64ToUint8Array(pkg.iv);
  const ciphertext = base64ToUint8Array(pkg.ciphertext);

  const derivedKey = await deriveVaultKey(passphrase, salt);

  let decryptedBuffer;
  try {
    decryptedBuffer = await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: VAULT_AAD,
        tagLength: 128
      },
      derivedKey,
      ciphertext
    );
  } catch (err) {
    const error = new Error('Decryption failed: Incorrect passphrase or tampered vault backup.');
    error.name = 'OperationError';
    throw error;
  }

  const decryptedJson = new TextDecoder().decode(decryptedBuffer);
  const keyMap = JSON.parse(decryptedJson);

  const { ownerId = null } = options;
  const restoredCount = await importAllRecordKeys(keyMap, ownerId);
  return {
    restoredCount,
    keyMap
  };
}
