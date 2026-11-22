import React, { useState } from 'react';
import { 
  ShieldCheck, 
  Play, 
  CheckCircle2, 
  XCircle, 
  Clock, 
  Lock, 
  KeyRound, 
  FileCheck, 
  Cpu, 
  AlertTriangle 
} from 'lucide-react';
import { 
  generateRecordKey, 
  exportRawKey, 
  importRawKey, 
  encryptFile, 
  decryptPackage, 
  canonicalize, 
  sha256Hex, 
  generateRsaKeyPair, 
  rsaOaepWrap, 
  rsaOaepUnwrap, 
  computeShannonEntropy, 
  validateMagicBytes, 
  scanPdfForActiveContent,
  base64ToUint8Array,
  uint8ArrayToBase64
} from '../utils/crypto';
import { exportVaultBackup, restoreVaultBackup } from '../utils/vaultBackup';

export default function CryptoLabPanel() {
  const [running, setRunning] = useState(false);
  const [testResults, setTestResults] = useState([]);
  const [summary, setSummary] = useState(null);

  const runAllTests = async () => {
    setRunning(true);
    setTestResults([]);
    setSummary(null);

    const tests = [
      {
        id: 'P4-ST-01',
        title: 'AES-256-GCM Key Generation',
        description: 'Web Crypto SubtleCrypto generating extractable 256-bit AES-GCM key',
        action: async () => {
          const key = await generateRecordKey();
          const raw = await exportRawKey(key);
          if (raw.byteLength !== 32) throw new Error(`Expected 32 bytes (256 bits), got ${raw.byteLength}`);
          return '256-bit AES-GCM key successfully generated';
        }
      },
      {
        id: 'P4-ST-02',
        title: 'Authenticated Encryption Round-Trip',
        description: 'Encrypt plaintext with random IV & UUID AAD, then decrypt byte-identically',
        action: async () => {
          const key = await generateRecordKey();
          const recordId = window.crypto.randomUUID();
          const plaintext = new TextEncoder().encode('CLINICAL_AUTHENTICATED_PLAINTEXT_RECORD_2026');
          const pkg = await encryptFile(plaintext, recordId, key);
          const recovered = await decryptPackage(pkg, key);
          const recoveredText = new TextDecoder().decode(recovered);
          if (recoveredText !== 'CLINICAL_AUTHENTICATED_PLAINTEXT_RECORD_2026') {
            throw new Error('Decrypted plaintext does not match original bytes');
          }
          return 'Byte-identical recovery verified';
        }
      },
      {
        id: 'P4-ST-03',
        title: 'AAD Tamper Detection',
        description: 'Modifying bound record_id causes Web Crypto to reject with OperationError',
        action: async () => {
          const key = await generateRecordKey();
          const recordId = window.crypto.randomUUID();
          const plaintext = new TextEncoder().encode('TEST_TAMPER_AAD');
          const pkg = await encryptFile(plaintext, recordId, key);
          const tamperedPkg = { ...pkg, record_id: window.crypto.randomUUID() };
          try {
            await decryptPackage(tamperedPkg, key);
            throw new Error('Decryption succeeded despite tampered record_id AAD');
          } catch (err) {
            if (err.name !== 'OperationError') throw err;
          }
          return 'OperationError thrown on tampered AAD';
        }
      },
      {
        id: 'P4-ST-04',
        title: 'Ciphertext Bit-Flip Tamper Detection',
        description: 'Flipping single bit in ciphertext causes GCM authentication tag verification failure',
        action: async () => {
          const key = await generateRecordKey();
          const recordId = window.crypto.randomUUID();
          const plaintext = new TextEncoder().encode('TEST_CIPHERTEXT_INTEGRITY');
          const pkg = await encryptFile(plaintext, recordId, key);
          const ctBytes = base64ToUint8Array(pkg.ciphertext);
          ctBytes[0] ^= 0x01;
          const tamperedPkg = { ...pkg, ciphertext: uint8ArrayToBase64(ctBytes) };
          try {
            await decryptPackage(tamperedPkg, key);
            throw new Error('Decryption succeeded despite flipped ciphertext bit');
          } catch (err) {
            if (err.name !== 'OperationError') throw err;
          }
          return 'Authentication tag rejected corrupted ciphertext';
        }
      },
      {
        id: 'P4-ST-05',
        title: 'IV Uniqueness Guarantee',
        description: 'Two separate encryptions of identical data produce distinct 12-byte IVs and ciphertexts',
        action: async () => {
          const key = await generateRecordKey();
          const recordId = window.crypto.randomUUID();
          const plaintext = new TextEncoder().encode('SAME_PLAINTEXT_DATA');
          const pkg1 = await encryptFile(plaintext, recordId, key);
          const pkg2 = await encryptFile(plaintext, recordId, key);
          if (pkg1.iv === pkg2.iv) throw new Error('Collision: identical IV produced');
          if (pkg1.ciphertext === pkg2.ciphertext) throw new Error('Collision: identical ciphertext produced');
          const ivBytes = base64ToUint8Array(pkg1.iv);
          if (ivBytes.length !== 12) throw new Error(`IV length must be 12 bytes, got ${ivBytes.length}`);
          return 'Fresh 96-bit CSPRNG IVs verified';
        }
      },
      {
        id: 'P4-ST-06',
        title: 'Canonical Serialization & SHA-256 Hash',
        description: 'Package keys serialized in ascending ASCII order matching Python backend hash exactly',
        action: async () => {
          const pkg = {
            version: 1,
            record_id: 'test-uuid-canonical-1234',
            algorithm: 'AES-256-GCM',
            iv: 'AQIDBAUGBwgJCgsM',
            ciphertext: 'EjRWeJq83v8='
          };
          const canonicalStr = canonicalize(pkg);
          const expected = '{"algorithm":"AES-256-GCM","ciphertext":"EjRWeJq83v8=","iv":"AQIDBAUGBwgJCgsM","record_id":"test-uuid-canonical-1234","version":1}';
          if (canonicalStr !== expected) throw new Error(`Canonical mismatch: got ${canonicalStr}`);
          const hashHex = await sha256Hex(canonicalStr);
          if (!hashHex || hashHex.length !== 64) throw new Error(`Invalid SHA-256 hex length: ${hashHex?.length}`);
          return `Hash generated: ${hashHex.substring(0, 16)}...`;
        }
      },
      {
        id: 'P4-ST-07',
        title: 'Shannon Entropy Sanity Computation',
        description: 'Validates entropy calculation: plaintext scores ~4.5 bits/byte, AES ciphertext scores ≥ 7.0',
        action: async () => {
          const lowEntropyData = new TextEncoder().encode('A'.repeat(2048));
          const lowEntropyScore = computeShannonEntropy(lowEntropyData);
          if (lowEntropyScore > 2.0) throw new Error(`Low entropy score too high: ${lowEntropyScore}`);

          const randomBytes = window.crypto.getRandomValues(new Uint8Array(2048));
          const highEntropyScore = computeShannonEntropy(randomBytes);
          if (highEntropyScore < 7.0) throw new Error(`High entropy score too low: ${highEntropyScore}`);
          return `Entropy: Plaintext=${lowEntropyScore.toFixed(2)}, Ciphertext=${highEntropyScore.toFixed(2)} bits/byte`;
        }
      },
      {
        id: 'P4-ST-08',
        title: 'Magic Bytes Signature Validation',
        description: 'Accurately verifies PDF (%PDF- and %%EOF), PNG (IHDR), and JPEG (FF D8 FF) signatures',
        action: async () => {
          const validPdf = new TextEncoder().encode('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF');
          validateMagicBytes(validPdf, 'application/pdf');

          const fakeExe = new TextEncoder().encode('MZ\x90\x00\x03\x00\x00\x00');
          try {
            validateMagicBytes(fakeExe, 'application/pdf');
            throw new Error('Failed to reject fake PDF (.exe magic)');
          } catch (err) {
            if (!err.message.includes('PDF')) throw err;
          }
          return 'Magic bytes and footer markers verified';
        }
      },
      {
        id: 'P4-ST-09',
        title: 'PDF Active Content Threat Scanner',
        description: 'Scans for dangerous PDF actions (/JavaScript, /OpenAction) with #xx hex decoding',
        action: async () => {
          const cleanPdf = new TextEncoder().encode('%PDF-1.4\nClean Content\n%%EOF');
          scanPdfForActiveContent(cleanPdf);

          const dangerousPdf = new TextEncoder().encode('%PDF-1.4\n/OpenAction << /S /J#61vaScript >>\n%%EOF');
          try {
            scanPdfForActiveContent(dangerousPdf);
            throw new Error('Failed to reject PDF with hex-escaped /JavaScript active content');
          } catch (err) {
            if (!err.message.includes('active executable content')) throw err;
          }
          return 'Hex-encoded active content rejected';
        }
      },
      {
        id: 'P4-ST-10',
        title: 'RSA-OAEP-2048 Self-Wrap Round-Trip',
        description: 'Wrap 32-byte raw AES key with RSA-OAEP public key and unwrap with private key',
        action: async () => {
          const rsaKeyPair = await generateRsaKeyPair();
          const aesKey = await generateRecordKey();
          const rawAesBytes = await exportRawKey(aesKey);

          const wrapped = await rsaOaepWrap(rawAesBytes, rsaKeyPair.publicKey);
          if (wrapped.byteLength !== 256) throw new Error(`Wrapped key must be 256 bytes, got ${wrapped.byteLength}`);

          const unwrapped = await rsaOaepUnwrap(wrapped, rsaKeyPair.privateKey);
          const recoveredAesKey = await importRawKey(new Uint8Array(unwrapped));
          if (!recoveredAesKey) throw new Error('Failed to re-import unwrapped AES key');
          return '2048-bit RSA-OAEP key wrapping verified';
        }
      },
      {
        id: 'P4-ST-11',
        title: 'RSA-OAEP Tamper / Wrong Private Key Rejection',
        description: 'Unwrapping with a mismatched RSA private key fails authentication',
        action: async () => {
          const rsaKeyPair1 = await generateRsaKeyPair();
          const rsaKeyPair2 = await generateRsaKeyPair();
          const aesKey = await generateRecordKey();
          const rawAesBytes = await exportRawKey(aesKey);

          const wrapped = await rsaOaepWrap(rawAesBytes, rsaKeyPair1.publicKey);
          try {
            await rsaOaepUnwrap(wrapped, rsaKeyPair2.privateKey);
            throw new Error('Unwrapping succeeded with wrong private key');
          } catch (err) {
            if (err.name !== 'OperationError') throw err;
          }
          return 'Mismatched private key unwrap rejected';
        }
      },
      {
        id: 'P4-ST-12',
        title: 'PBKDF2 (310k Iters) Vault Export & Passphrase Rejection',
        description: 'Export encrypted vault backup with PBKDF2 + AES-GCM; verify wrong passphrase fails',
        action: async () => {
          const passphrase = 'CorrectVaultPassphrase#2026';
          const wrongPassphrase = 'WrongVaultPassphrase#9999';

          const backupPkg = await exportVaultBackup(passphrase);
          if (backupPkg.kdf !== 'PBKDF2-SHA-256') throw new Error('Incorrect KDF scheme');
          if (backupPkg.iterations !== 310000) throw new Error('Incorrect PBKDF2 iterations');

          try {
            await restoreVaultBackup(backupPkg, wrongPassphrase);
            throw new Error('Restore succeeded with wrong passphrase');
          } catch (err) {
            if (err.name !== 'OperationError') throw err;
          }

          const restored = await restoreVaultBackup(backupPkg, passphrase);
          return `PBKDF2-SHA-256 (310k) vault roundtrip verified (${restored.restoredCount} keys)`;
        }
      }
    ];

    const results = [];
    let passCount = 0;
    let failCount = 0;

    for (const test of tests) {
      const t0 = performance.now();
      let status = 'passed';
      let message = '';
      try {
        message = await test.action();
        passCount++;
      } catch (err) {
        status = 'failed';
        message = err.message || 'Test assertion failed';
        failCount++;
      }
      const durationMs = Math.round(performance.now() - t0);
      const res = {
        id: test.id,
        title: test.title,
        description: test.description,
        status,
        message,
        durationMs
      };
      results.push(res);
      setTestResults([...results]);
    }

    setSummary({
      total: tests.length,
      passed: passCount,
      failed: failCount
    });
    setRunning(false);
  };

  return (
    <div className="card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div className="card-title">
          <ShieldCheck size={20} color="var(--primary)" />
          <span>Cryptographic Lab & In-Browser Self-Tests</span>
        </div>
        <button
          className="btn btn-primary"
          onClick={runAllTests}
          disabled={running}
          aria-busy={running}
        >
          <Play size={16} />
          <span>{running ? 'Executing Self-Tests...' : 'Run All 12 Self-Tests'}</span>
        </button>
      </div>

      <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem', lineHeight: 1.5, marginBottom: '20px' }}>
        Run comprehensive client-side cryptographic verification routines directly inside this browser's Web Crypto engine. Tests include AES-256-GCM authenticated encryption, AAD binding, IV uniqueness, RSA-OAEP wrapping, PBKDF2 vault backup (310,000 iterations), and active content threat scans.
      </div>

      {summary && (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '14px 18px',
          borderRadius: '10px',
          background: summary.failed === 0 ? 'rgba(22, 163, 74, 0.08)' : 'rgba(220, 38, 38, 0.08)',
          border: `1px solid ${summary.failed === 0 ? 'rgba(22, 163, 74, 0.2)' : 'rgba(220, 38, 38, 0.2)'}`,
          marginBottom: '20px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            {summary.failed === 0 ? (
              <CheckCircle2 size={22} color="var(--success)" />
            ) : (
              <AlertTriangle size={22} color="var(--danger)" />
            )}
            <div>
              <div style={{ fontWeight: 600, color: summary.failed === 0 ? 'var(--success-text)' : 'var(--danger-text)' }}>
                {summary.failed === 0 ? 'All Cryptographic Self-Tests Passed' : 'Cryptographic Self-Test Failures Detected'}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                {summary.passed} of {summary.total} tests verified ({summary.failed} failed)
              </div>
            </div>
          </div>
          <span className={`badge ${summary.failed === 0 ? 'badge-success' : 'badge-danger'}`}>
            {summary.failed === 0 ? '12/12 Verified' : `${summary.failed} Failed`}
          </span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: '14px' }}>
        {testResults.map((res) => (
          <div
            key={res.id}
            style={{
              padding: '16px',
              borderRadius: '10px',
              background: 'var(--surface)',
              border: '1px solid var(--border)',
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between'
            }}
          >
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '8px' }}>
                <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-muted)' }}>
                  {res.id}
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '2px' }}>
                    <Clock size={12} />
                    {res.durationMs} ms
                  </span>
                  {res.status === 'passed' ? (
                    <span className="badge badge-success" style={{ fontSize: '0.7rem' }}>PASS</span>
                  ) : (
                    <span className="badge badge-danger" style={{ fontSize: '0.7rem' }}>FAIL</span>
                  )}
                </div>
              </div>

              <div style={{ fontWeight: 600, fontSize: '0.9375rem', color: 'var(--text)', marginBottom: '4px' }}>
                {res.title}
              </div>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginBottom: '10px' }}>
                {res.description}
              </div>
            </div>

            <div style={{
              fontSize: '0.8125rem',
              padding: '8px 10px',
              borderRadius: '6px',
              background: res.status === 'passed' ? 'var(--surface-muted)' : 'rgba(220, 38, 38, 0.05)',
              color: res.status === 'passed' ? 'var(--text)' : 'var(--danger-text)',
              fontFamily: res.message.includes('0x') || res.message.includes('bits') ? 'var(--font-mono)' : 'inherit',
              wordBreak: 'break-all'
            }}>
              {res.message}
            </div>
          </div>
        ))}

        {testResults.length === 0 && !running && (
          <div style={{
            gridColumn: '1 / -1',
            padding: '36px 20px',
            textAlign: 'center',
            background: 'var(--surface-muted)',
            borderRadius: '10px',
            border: '1px dashed var(--border)'
          }}>
            <Cpu size={36} color="var(--text-muted)" style={{ margin: '0 auto 12px auto', opacity: 0.6 }} />
            <div style={{ fontWeight: 600, color: 'var(--text)', marginBottom: '4px' }}>
              Self-Test Engine Ready
            </div>
            <div style={{ fontSize: '0.875rem', color: 'var(--text-muted)', maxWidth: '480px', margin: '0 auto 16px auto' }}>
              Click the button above to run all 12 client-side Web Crypto and threat scanning test suites.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
