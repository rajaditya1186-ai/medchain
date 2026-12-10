export function uint8ArrayToBase64(uint8Array) {
  let binary = '';
  const len = uint8Array.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(uint8Array[i]);
  }
  return window.btoa(binary);
}

export function base64ToUint8Array(base64String) {
  if (!base64String || typeof base64String !== 'string') {
    throw new Error('Invalid Base64 format: input is empty or not a string.');
  }
  const clean = base64String.replace(/\s+/g, '');
  const binary = window.atob(clean);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function arrayBufferToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function generateRecordKey() {
  return await window.crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256
    },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function exportRawKey(cryptoKey) {
  return await window.crypto.subtle.exportKey('raw', cryptoKey);
}

export async function importRawKey(rawBytes) {
  return await window.crypto.subtle.importKey(
    'raw',
    rawBytes,
    {
      name: 'AES-GCM',
      length: 256
    },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function encryptFile(fileBytes, recordId, cryptoKey) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(recordId);

  const ciphertextBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aad,
      tagLength: 128
    },
    cryptoKey,
    fileBytes
  );

  const packageData = {
    version: 1,
    record_id: recordId,
    algorithm: 'AES-256-GCM',
    iv: uint8ArrayToBase64(iv),
    ciphertext: uint8ArrayToBase64(new Uint8Array(ciphertextBuffer))
  };

  return packageData;
}

export async function decryptPackage(packageData, cryptoKey) {
  const iv = base64ToUint8Array(packageData.iv);
  const ciphertext = base64ToUint8Array(packageData.ciphertext);
  const aad = new TextEncoder().encode(packageData.record_id);

  const plaintextBuffer = await window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aad,
      tagLength: 128
    },
    cryptoKey,
    ciphertext
  );

  return new Uint8Array(plaintextBuffer);
}

export function canonicalize(packageData) {
  const canonicalObj = {
    algorithm: packageData.algorithm || 'AES-256-GCM',
    ciphertext: packageData.ciphertext || '',
    iv: packageData.iv || '',
    record_id: packageData.record_id || '',
    version: Number(packageData.version || 1)
  };
  return JSON.stringify(canonicalObj);
}

export async function sha256Hex(data) {
  let buffer;
  if (typeof data === 'string') {
    buffer = new TextEncoder().encode(data);
  } else if (data instanceof Uint8Array) {
    buffer = data.buffer;
  } else {
    buffer = data;
  }
  const digestBuffer = await window.crypto.subtle.digest('SHA-256', buffer);
  return arrayBufferToHex(digestBuffer);
}

export async function generateRsaKeyPair() {
  return await window.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256'
    },
    true,
    ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt']
  );
}

export async function rsaOaepWrap(rawAesKeyBytes, rsaPublicKey) {
  return await window.crypto.subtle.encrypt(
    {
      name: 'RSA-OAEP'
    },
    rsaPublicKey,
    rawAesKeyBytes
  );
}

export async function rsaOaepUnwrap(wrappedKeyBytes, rsaPrivateKey) {
  return await window.crypto.subtle.decrypt(
    {
      name: 'RSA-OAEP'
    },
    rsaPrivateKey,
    wrappedKeyBytes
  );
}

export async function importDoctorPublicKey(spkiBase64) {
  const derBytes = base64ToUint8Array(spkiBase64);
  return await window.crypto.subtle.importKey(
    'spki',
    derBytes,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256'
    },
    true,
    ['wrapKey', 'encrypt']
  );
}

export async function wrapAesKeyWithSpki(rawAesKeyBytes, spkiBase64) {
  const rsaPub = await importDoctorPublicKey(spkiBase64);
  const wrappedBuffer = await rsaOaepWrap(rawAesKeyBytes, rsaPub);
  return uint8ArrayToBase64(new Uint8Array(wrappedBuffer));
}

export async function computeSpkiFingerprint(spkiBase64) {
  const derBytes = base64ToUint8Array(spkiBase64);
  return await sha256Hex(derBytes);
}

export function computeShannonEntropy(bytes) {
  if (!bytes || bytes.length === 0) return 0;
  const frequencies = new Array(256).fill(0);
  for (let i = 0; i < bytes.length; i++) {
    frequencies[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (frequencies[i] > 0) {
      const p = frequencies[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

export function sanitizeFilename(filename) {
  if (!filename) return 'record.pdf';
  let clean = filename.replace(/\\/g, '/');
  clean = clean.split('/').pop();
  clean = clean.replace(/[\x00-\x1f\x7f]/g, '');
  clean = clean.replace(/[<>:"/\\|?*]/g, '_');
  clean = clean.replace(/^\.+/, '');
  if (!clean) clean = 'record.pdf';
  if (clean.length > 255) {
    clean = clean.slice(-255);
  }
  return clean;
}

export function validateMagicBytes(fileBytes, declaredMime) {
  if (!fileBytes || fileBytes.length < 8) {
    throw new Error('File too small to be a valid document or image.');
  }

  const normalizedMime = typeof declaredMime === 'string'
    ? declaredMime.split(';')[0].trim().toLowerCase()
    : '';

  const isPdf = fileBytes[0] === 0x25 && fileBytes[1] === 0x50 && fileBytes[2] === 0x44 && fileBytes[3] === 0x46 && fileBytes[4] === 0x2D;
  const isPng = fileBytes[0] === 0x89 && fileBytes[1] === 0x50 && fileBytes[2] === 0x4E && fileBytes[3] === 0x47 &&
                fileBytes[4] === 0x0D && fileBytes[5] === 0x0A && fileBytes[6] === 0x1A && fileBytes[7] === 0x0A;
  const isJpeg = fileBytes[0] === 0xFF && fileBytes[1] === 0xD8 && fileBytes[2] === 0xFF;

  const verifyPngChunk = () => {
    if (fileBytes.length >= 16) {
      const ihdr = new TextDecoder('latin1').decode(fileBytes.slice(12, 16));
      if (ihdr !== 'IHDR') throw new Error('Invalid PNG structure: IHDR chunk missing.');
    }
    return 'image/png';
  };

  if (normalizedMime === 'application/pdf') {
    if (!isPdf) throw new Error('File does not match declared PDF format (%PDF- signature missing).');
    const tailStart = Math.max(0, fileBytes.length - 1024);
    const tailString = new TextDecoder('latin1').decode(fileBytes.slice(tailStart));
    if (!tailString.includes('%%EOF')) {
      throw new Error('Corrupted or truncated PDF: %%EOF marker missing from file footer.');
    }
    return 'application/pdf';
  }

  const isWebP = fileBytes.length >= 12 &&
                 fileBytes[0] === 0x52 && fileBytes[1] === 0x49 && fileBytes[2] === 0x46 && fileBytes[3] === 0x46 &&
                 fileBytes[8] === 0x57 && fileBytes[9] === 0x45 && fileBytes[10] === 0x42 && fileBytes[11] === 0x50;

  const imageMimes = ['image/png', 'image/x-png', 'image/jpeg', 'image/jpg', 'image/pjpeg'];
  if (imageMimes.includes(normalizedMime)) {
    if (isPng) return verifyPngChunk();
    if (isJpeg) return 'image/jpeg';
    const webpHint = isWebP ? ' (WebP image detected; please convert or export as PNG, JPEG, or PDF)' : '';
    if (normalizedMime === 'image/png' || normalizedMime === 'image/x-png') {
      throw new Error(`File does not match declared PNG format signature${webpHint}.`);
    }
    throw new Error(`File does not match declared JPEG format signature${webpHint}.`);
  }

  if (isPdf) {
    const tailStart = Math.max(0, fileBytes.length - 1024);
    const tailString = new TextDecoder('latin1').decode(fileBytes.slice(tailStart));
    if (!tailString.includes('%%EOF')) {
      throw new Error('Corrupted or truncated PDF: %%EOF marker missing from file footer.');
    }
    return 'application/pdf';
  }
  if (isPng) return verifyPngChunk();
  if (isJpeg) return 'image/jpeg';

  throw new Error('Unsupported format. Only authentic PDF, PNG, and JPEG documents are permitted.');
}

export function scanPdfForActiveContent(fileBytes) {
  const content = new TextDecoder('latin1').decode(fileBytes);
  const decodedContent = content.replace(/#([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  const forbiddenTokens = [
    '/JavaScript',
    '/JS',
    '/Launch',
    '/EmbeddedFiles',
    '/SubmitForm',
    '/OpenAction',
    '/RichMedia',
    '/ImportData',
    '/AA'
  ];

  for (const token of forbiddenTokens) {
    if (decodedContent.includes(token)) {
      throw new Error(`Security validation failed: PDF contains active executable content (${token}).`);
    }
  }
  return true;
}

export async function decryptAuthorizedRecordPackage(
  recordId,
  { apiClient, getDoctorPrivateKey, getEtaPrivateKey, unwrapRecordKey }
) {
  const resData = await apiClient.get(`/records/${recordId}/package`);
  const { package: pkg, envelope, package_hash: expectedHash } = resData;
  if (!pkg) {
    throw new Error('Encrypted package unavailable from server.');
  }
  if (pkg.record_id !== recordId) {
    throw new Error('Package/record mismatch: server returned a package bound to a different record.');
  }
  if (expectedHash) {
    const computedHash = await sha256Hex(canonicalize(pkg));
    if (computedHash.toLowerCase() !== expectedHash.toLowerCase()) {
      throw new Error(`Integrity hash mismatch: Computed ${computedHash} != Declared ${expectedHash}`);
    }
  }
  if (!envelope || !envelope.wrapped_key) {
    throw new Error('No recipient key envelope found for your doctor account on this record.');
  }

  let unwrappedAesKey;
  if (envelope.recipient_user_id === 'emergency_triage' || Boolean(envelope.eta_key_fingerprint)) {
    const etaPrivKey = await getEtaPrivateKey();
    unwrappedAesKey = await unwrapRecordKey(envelope.wrapped_key, etaPrivKey);
  } else {
    const rsaPrivKey = await getDoctorPrivateKey();
    if (!rsaPrivKey) {
      throw new Error('Your RSA private key was not found in this browser. Please generate and register a new keypair.');
    }
    unwrappedAesKey = await unwrapRecordKey(envelope.wrapped_key, rsaPrivKey);
  }

  const plaintextBytes = await decryptPackage(pkg, unwrappedAesKey);
  return { pkg, envelope, plaintextBytes };
}
