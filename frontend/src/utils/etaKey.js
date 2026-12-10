import { ALLOW_DEMO_ETA_KEY, ETA_PRIVATE_KEY_ENV } from '../config/constants';

export async function fetchEtaPrivateKeyPem() {
  if (ALLOW_DEMO_ETA_KEY && ETA_PRIVATE_KEY_ENV) {
    return ETA_PRIVATE_KEY_ENV;
  }
  if (typeof sessionStorage !== 'undefined') {
    const sessionPem = sessionStorage.getItem('medchain_eta_private_key');
    if (sessionPem) return sessionPem;
  }
  return null;
}

export function storeEtaPrivateKeyPem(pem) {
  if (typeof sessionStorage !== 'undefined' && pem && pem.includes('PRIVATE KEY')) {
    sessionStorage.setItem('medchain_eta_private_key', pem.trim());
    return true;
  }
  return false;
}

export function pemToDer(pem) {
  const clean = pem
    .replace(/-----BEGIN [A-Z ]+-----/, '')
    .replace(/-----END [A-Z ]+-----/, '')
    .replace(/\s+/g, '');
  const binaryString = window.atob(clean);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes.buffer;
}

export async function getEtaPrivateKey() {
  const pem = await fetchEtaPrivateKeyPem();
  if (!pem) {
    throw new Error('Emergency Triage Authority private key is not configured.');
  }
  const der = pemToDer(pem);
  return await window.crypto.subtle.importKey(
    'pkcs8',
    der,
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256'
    },
    false,
    ['decrypt', 'unwrapKey']
  );
}
