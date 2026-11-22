export async function fetchEtaPrivateKeyPem() {
  if (typeof import.meta !== 'undefined' && import.meta.env && import.meta.env.VITE_ETA_PRIVATE_KEY_PEM) {
    return import.meta.env.VITE_ETA_PRIVATE_KEY_PEM;
  }
  if (typeof sessionStorage !== 'undefined') {
    const sessionPem = sessionStorage.getItem('medchain_eta_private_key');
    if (sessionPem) return sessionPem;
  }
  try {
    const res = await fetch('/zkp/eta_private_key.pem');
    if (res.ok) {
      const pem = await res.text();
      if (pem && pem.includes('PRIVATE KEY')) {
        return pem;
      }
    }
  } catch (err) {}
  return null;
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
    true,
    ['decrypt', 'unwrapKey']
  );
}
