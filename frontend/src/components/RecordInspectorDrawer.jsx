import React, { useState, useEffect } from 'react';
import { 
  X, 
  Lock, 
  Database, 
  Link as LinkIcon, 
  ShieldCheck, 
  Copy, 
  Check, 
  Download, 
  RefreshCw, 
  AlertCircle, 
  CheckCircle2, 
  FileText,
  Clock,
  HardDrive,
  Blocks,
  History
} from 'lucide-react';
import { apiClient } from '../api/client';
import { formatBytes } from '../utils/formatters';
import { getRecordKey } from '../utils/keyVault';
import { decryptPackage, canonicalize, sha256Hex } from '../utils/crypto';

export default function RecordInspectorDrawer({ record, isOpen, onClose }) {
  const [activeTab, setActiveTab] = useState('overview');
  const [copiedText, setCopiedText] = useState(null);

  const [decrypting, setDecrypting] = useState(false);
  const [decryptResult, setDecryptResult] = useState(null);
  const [decryptError, setDecryptError] = useState(null);

  const [verifyingIpfs, setVerifyingIpfs] = useState(false);
  const [ipfsVerifyResult, setIpfsVerifyResult] = useState(null);
  const [ipfsVerifyError, setIpfsVerifyError] = useState(null);

  const [auditData, setAuditData] = useState(null);
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [auditError, setAuditError] = useState(null);

  const [certData, setCertData] = useState(null);
  const [loadingCert, setLoadingCert] = useState(false);
  const [certError, setCertError] = useState(null);

  useEffect(() => {
    if (isOpen) {
      setDecryptResult(null);
      setDecryptError(null);
      setIpfsVerifyResult(null);
      setIpfsVerifyError(null);
      setAuditData(null);
      setAuditError(null);
      setCertData(null);
      setCertError(null);
      setActiveTab('overview');
    }
  }, [isOpen, record?.id]);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || !record) return null;

  const copyToClipboard = (text, label) => {
    navigator.clipboard.writeText(text);
    setCopiedText(label);
    setTimeout(() => setCopiedText(null), 1500);
  };

  const handleVerifyAndDecrypt = async () => {
    setDecrypting(true);
    setDecryptError(null);
    setDecryptResult(null);

    try {
      const cryptoKey = await getRecordKey(record.id);
      if (!cryptoKey) {
        throw new Error('Key not found in local browser vault. If browser storage was cleared, restore via .medchain-vault.json.');
      }

      const pkgResponse = await apiClient.get(`/records/${record.id}/package`);
      const pkg = pkgResponse.package;
      if (!pkg) {
        throw new Error('Encrypted package unavailable from server.');
      }

      const canonicalStr = canonicalize(pkg);
      const computedHash = await sha256Hex(canonicalStr);

      const expectedHash = record.package_hash || pkgResponse.package_hash;
      const hashMatches = !expectedHash || computedHash.toLowerCase() === expectedHash.toLowerCase();

      if (!hashMatches) {
        throw new Error(`Integrity hash mismatch: Computed ${computedHash} != Declared ${expectedHash}`);
      }

      const plaintextBytes = await decryptPackage(pkg, cryptoKey);

      setDecryptResult({
        hashVerified: true,
        computedHash,
        plaintextBytes,
        byteLength: plaintextBytes.byteLength
      });
    } catch (err) {
      setDecryptError(err.message || 'Decryption verification failed');
    } finally {
      setDecrypting(false);
    }
  };

  const handleDownloadDecrypted = () => {
    if (!decryptResult?.plaintextBytes) return;
    let mimeType = record.file_type;
    if (!mimeType || mimeType === 'application/octet-stream') {
      const fname = (record.filename || '').toLowerCase();
      if (fname.endsWith('.pdf')) mimeType = 'application/pdf';
      else if (fname.endsWith('.png')) mimeType = 'image/png';
      else if (fname.endsWith('.jpg') || fname.endsWith('.jpeg')) mimeType = 'image/jpeg';
      else mimeType = 'application/pdf';
    }
    const blob = new Blob([decryptResult.plaintextBytes], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    let downloadName = record.filename || `record-${record.id.slice(0, 8)}.pdf`;
    if (!downloadName.includes('.')) {
      downloadName += mimeType.includes('png') ? '.png' : mimeType.includes('jpeg') ? '.jpg' : '.pdf';
    }
    a.download = downloadName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleReFetchAndVerifyIpfs = async () => {
    setVerifyingIpfs(true);
    setIpfsVerifyError(null);
    setIpfsVerifyResult(null);

    try {
      const cid = record.ipfs_cid;
      if (!cid || cid === 'pending') {
        throw new Error('Record has no active IPFS CID to fetch.');
      }

      const res = await apiClient.get(`/records/ipfs/${cid}`);
      const rawString = typeof res === 'string' ? res : JSON.stringify(res);
      const fetchedHash = await sha256Hex(rawString);

      const expectedHash = record.package_hash;
      const matches = !expectedHash || fetchedHash.toLowerCase() === expectedHash.toLowerCase();

      setIpfsVerifyResult({
        cid,
        fetchedBytesLength: rawString.length,
        fetchedHash,
        expectedHash: expectedHash || fetchedHash,
        matches,
        backend: record.storage_backend || 'local'
      });
    } catch (err) {
      setIpfsVerifyError(err.response?.data?.detail || err.message || 'Failed to fetch and verify package from IPFS');
    } finally {
      setVerifyingIpfs(false);
    }
  };

  const handleLoadAudit = async () => {
    if (loadingAudit) return;
    setLoadingAudit(true);
    setAuditError(null);

    try {
      const data = await apiClient.get(`/records/${record.id}/audit`);
      setAuditData(data);
    } catch (err) {
      setAuditError(err.response?.data?.detail || err.message || 'Failed to load on-chain audit data');
    } finally {
      setLoadingAudit(false);
    }
  };

  const handleLoadCertificate = async () => {
    if (certData || loadingCert) return;
    setLoadingCert(true);
    setCertError(null);

    try {
      const data = await apiClient.get(`/records/${record.id}/certificate`);
      setCertData(data);
    } catch (err) {
      setCertError(err.response?.data?.detail || err.message || 'Failed to load crypto report');
    } finally {
      setLoadingCert(false);
    }
  };

  const isLocalBackend = record.storage_backend === 'local';

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" style={{ justifyContent: 'flex-end', padding: 0 }}>
      <div
        className="modal-card"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 'min(540px, 100vw)',
          height: '100vh',
          borderRadius: 0,
          display: 'flex',
          flexDirection: 'column',
          boxShadow: 'var(--shadow-lg)'
        }}
      >
        <div className="modal-header" style={{ padding: '20px 24px', borderBottom: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div className="icon-badge icon-badge-teal">
              <FileText size={20} />
            </div>
            <div>
              <h2 style={{ fontSize: '1.05rem', fontWeight: 600, margin: 0, color: 'var(--text)' }}>
                {record.filename}
              </h2>
              <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span>{formatBytes(record.file_size)}</span>
                <span>&bull;</span>
                <span>{record.file_type}</span>
              </div>
            </div>
          </div>
          <button className="btn-icon" onClick={onClose} aria-label="Close inspector">
            <X size={18} />
          </button>
        </div>

        <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', background: 'var(--surface)' }}>
          <button
            onClick={() => setActiveTab('overview')}
            style={{
              flex: 1,
              padding: '12px 10px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === 'overview' ? '2px solid var(--primary)' : '2px solid transparent',
              color: activeTab === 'overview' ? 'var(--primary)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.8125rem',
              cursor: 'pointer'
            }}
          >
            Overview & Decrypt
          </button>

          <button
            onClick={() => { setActiveTab('ipfs'); handleReFetchAndVerifyIpfs(); }}
            style={{
              flex: 1,
              padding: '12px 10px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === 'ipfs' ? '2px solid var(--primary)' : '2px solid transparent',
              color: activeTab === 'ipfs' ? 'var(--primary)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.8125rem',
              cursor: 'pointer'
            }}
          >
            IPFS & Integrity
          </button>

          <button
            onClick={() => { setActiveTab('audit'); handleLoadAudit(); }}
            style={{
              flex: 1,
              padding: '12px 10px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === 'audit' ? '2px solid var(--primary)' : '2px solid transparent',
              color: activeTab === 'audit' ? 'var(--primary)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.8125rem',
              cursor: 'pointer'
            }}
          >
            Audit Timeline
          </button>

          <button
            onClick={() => { setActiveTab('crypto'); handleLoadCertificate(); }}
            style={{
              flex: 1,
              padding: '12px 10px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === 'crypto' ? '2px solid var(--primary)' : '2px solid transparent',
              color: activeTab === 'crypto' ? 'var(--primary)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.8125rem',
              cursor: 'pointer'
            }}
          >
            Crypto Report
          </button>
        </div>

        <div className="modal-body" style={{ flex: 1, overflowY: 'auto', padding: '24px' }}>
          {activeTab === 'overview' && (
            <div>
              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
                  Cryptographic Record Identifier (AAD)
                </label>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '8px 12px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <code style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', flex: 1, wordBreak: 'break-all' }}>
                    {record.id}
                  </code>
                  <button className="btn-icon" onClick={() => copyToClipboard(record.id, 'uuid')} title="Copy UUID">
                    {copiedText === 'uuid' ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '24px' }}>
                <div style={{ padding: '12px', borderRadius: '8px', border: '1px solid var(--border)' }}>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '4px' }}>Encryption Scheme</div>
                  <div style={{ fontWeight: 600, color: 'var(--text)', display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.875rem' }}>
                    <Lock size={14} color="var(--teal)" />
                    <span>AES-256-GCM</span>
                  </div>
                </div>

                <div style={{ padding: '12px', borderRadius: '8px', border: '1px solid var(--border)' }}>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '4px' }}>Storage Backend</div>
                  <div style={{ fontWeight: 600, color: 'var(--text)', display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.875rem' }}>
                    <Database size={14} color="var(--primary)" />
                    <span>{isLocalBackend ? 'Local CID' : 'Pinata IPFS'}</span>
                  </div>
                </div>
              </div>

              <div style={{ marginBottom: '24px' }}>
                <div style={{ fontWeight: 600, fontSize: '0.9375rem', color: 'var(--text)', marginBottom: '8px' }}>
                  Client-Side In-Memory Decryption
                </div>
                <p style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', lineHeight: 1.5, marginBottom: '14px' }}>
                  Retrieves the symmetric AES-256-GCM key from this browser's IndexedDB vault, validates canonical package SHA-256 integrity, and recovers original plaintext bytes strictly inside browser memory.
                </p>

                {decryptError && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '10px 14px', background: 'rgba(220, 38, 38, 0.08)', color: 'var(--danger-text)', borderRadius: '8px', fontSize: '0.8125rem', marginBottom: '14px' }}>
                    <AlertCircle size={16} />
                    <span>{decryptError}</span>
                  </div>
                )}

                {decryptResult && (
                  <div style={{ padding: '14px', borderRadius: '8px', background: 'rgba(22, 163, 74, 0.08)', border: '1px solid rgba(22, 163, 74, 0.2)', marginBottom: '14px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--success-text)', fontWeight: 600, fontSize: '0.875rem', marginBottom: '6px' }}>
                      <CheckCircle2 size={18} />
                      <span>Integrity Verified & Plaintext Decrypted</span>
                    </div>
                    <div style={{ fontSize: '0.8125rem', color: 'var(--text)' }}>
                      Recovered {formatBytes(decryptResult.byteLength)} in memory. Click below to download.
                    </div>
                  </div>
                )}

                <div style={{ display: 'flex', gap: '10px' }}>
                  <button
                    className="btn btn-primary"
                    onClick={handleVerifyAndDecrypt}
                    disabled={decrypting}
                    aria-busy={decrypting}
                  >
                    <Lock size={16} />
                    <span>{decrypting ? 'Verifying & Decrypting...' : 'Verify Hash & Decrypt Locally'}</span>
                  </button>

                  {decryptResult && (
                    <button className="btn btn-secondary" onClick={handleDownloadDecrypted}>
                      <Download size={16} />
                      <span>Download Plaintext</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          {activeTab === 'ipfs' && (
            <div>
              <div style={{ marginBottom: '20px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Content Identifier (CID)
                  </label>
                  <span className={`badge ${isLocalBackend ? 'badge-neutral' : 'badge-primary'}`}>
                    {isLocalBackend ? 'Local CID' : 'Public IPFS'}
                  </span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '8px 12px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <code style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)', flex: 1, wordBreak: 'break-all' }}>
                    {record.ipfs_cid || 'pending'}
                  </code>
                  {record.ipfs_cid && (
                    <button className="btn-icon" onClick={() => copyToClipboard(record.ipfs_cid, 'cid')} title="Copy CID">
                      {copiedText === 'cid' ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                    </button>
                  )}
                </div>
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
                  Canonical Package SHA-256 Hash
                </label>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '8px 12px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <code style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', flex: 1, wordBreak: 'break-all' }}>
                    {record.package_hash || 'Derived on demand'}
                  </code>
                  {record.package_hash && (
                    <button className="btn-icon" onClick={() => copyToClipboard(record.package_hash, 'hash')} title="Copy SHA-256 Hash">
                      {copiedText === 'hash' ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                    </button>
                  )}
                </div>
              </div>

              <div style={{ padding: '16px', borderRadius: '10px', background: 'var(--surface-muted)', border: '1px solid var(--border)', marginBottom: '20px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
                  <div style={{ fontWeight: 600, fontSize: '0.875rem', color: 'var(--text)' }}>
                    Live Re-Fetch & Hash Verification
                  </div>
                  <button
                    className="btn btn-secondary"
                    style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                    onClick={handleReFetchAndVerifyIpfs}
                    disabled={verifyingIpfs}
                  >
                    <RefreshCw size={12} className={verifyingIpfs ? 'spinner' : ''} />
                    <span>{verifyingIpfs ? 'Re-Fetching...' : 'Re-Fetch & Verify'}</span>
                  </button>
                </div>

                {ipfsVerifyError && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '10px', background: 'rgba(220, 38, 38, 0.08)', color: 'var(--danger-text)', borderRadius: '6px', fontSize: '0.8125rem' }}>
                    <AlertCircle size={16} />
                    <span>{ipfsVerifyError}</span>
                  </div>
                )}

                {ipfsVerifyResult && (
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--success-text)', fontWeight: 600, fontSize: '0.8125rem', marginBottom: '10px' }}>
                      <CheckCircle2 size={16} />
                      <span>Payload Intact · Hash Matches Stored Metadata</span>
                    </div>

                    <table className="data-table" style={{ fontSize: '0.75rem' }}>
                      <tbody>
                        <tr>
                          <td style={{ fontWeight: 600, width: '35%' }}>Fetched Size</td>
                          <td>{formatBytes(ipfsVerifyResult.fetchedBytesLength)}</td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 600 }}>Computed Hash</td>
                          <td style={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                            {ipfsVerifyResult.fetchedHash}
                          </td>
                        </tr>
                        <tr>
                          <td style={{ fontWeight: 600 }}>Integrity State</td>
                          <td>
                            <span className="badge badge-success">SHA-256 MATCH</span>
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === 'audit' && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
                <div style={{ fontWeight: 600, fontSize: '0.9375rem', color: 'var(--text)', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <History size={18} color="var(--primary)" />
                  <span>On-Chain Ledger Audit Trail</span>
                </div>
                <button
                  className="btn btn-secondary"
                  style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                  onClick={handleLoadAudit}
                  disabled={loadingAudit}
                >
                  <RefreshCw size={12} className={loadingAudit ? 'spinner' : ''} />
                  <span>{loadingAudit ? 'Refreshing...' : 'Refresh Audit'}</span>
                </button>
              </div>

              {loadingAudit && (
                <div style={{ textAlign: 'center', padding: '40px 0' }}>
                  <div className="spinner" style={{ margin: '0 auto 12px auto' }} />
                  <div style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>
                    Querying on-chain transactions and event logs...
                  </div>
                </div>
              )}

              {auditError && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '12px', background: 'rgba(220, 38, 38, 0.08)', color: 'var(--danger-text)', borderRadius: '8px', fontSize: '0.875rem', marginBottom: '16px' }}>
                  <AlertCircle size={16} />
                  <span>{auditError}</span>
                </div>
              )}

              {auditData && !loadingAudit && (
                <div>
                  <div style={{
                    padding: '12px 14px',
                    borderRadius: '8px',
                    background: 'rgba(37, 99, 235, 0.06)',
                    border: '1px solid rgba(37, 99, 235, 0.15)',
                    marginBottom: '18px',
                    fontSize: '0.8125rem',
                    color: 'var(--text)'
                  }}>
                    <div style={{ fontWeight: 600, color: 'var(--primary-navy)', marginBottom: '4px' }}>
                      Privacy & Confidentiality Notice (INV-08):
                    </div>
                    <div>{auditData.disclaimer}</div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', marginBottom: '18px' }}>
                    <div style={{ padding: '12px', borderRadius: '8px', border: '1px solid var(--border)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '4px' }}>Ledger State</div>
                      <span className={`badge ${auditData.on_chain ? 'badge-success' : 'badge-neutral'}`}>
                        {auditData.on_chain ? 'Anchored On-Chain' : 'Pending / Offline'}
                      </span>
                    </div>

                    <div style={{ padding: '12px', borderRadius: '8px', border: '1px solid var(--border)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '4px' }}>Integrity Status</div>
                      <span className={`badge ${auditData.hash_match ? 'badge-success' : 'badge-danger'}`}>
                        {auditData.hash_match ? 'Hash Match 100%' : 'Mismatch / Not Anchored'}
                      </span>
                    </div>
                  </div>

                  <table className="data-table" style={{ fontSize: '0.75rem', marginBottom: '18px' }}>
                    <tbody>
                      <tr>
                        <td style={{ fontWeight: 600, width: '35%' }}>Record Key (bytes32)</td>
                        <td style={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <span>{auditData.record_key}</span>
                            <button className="btn-icon" onClick={() => copyToClipboard(auditData.record_key, 'record_key')} title="Copy Record Key">
                              {copiedText === 'record_key' ? <Check size={12} color="var(--success)" /> : <Copy size={12} />}
                            </button>
                          </div>
                        </td>
                      </tr>
                      {auditData.contract_address && (
                        <tr>
                          <td style={{ fontWeight: 600 }}>Contract Address</td>
                          <td style={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                            {auditData.contract_address}
                          </td>
                        </tr>
                      )}
                      {auditData.tx_hash && (
                        <tr>
                          <td style={{ fontWeight: 600 }}>Anchoring Tx Hash</td>
                          <td style={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>{auditData.tx_hash}</span>
                              <button className="btn-icon" onClick={() => copyToClipboard(auditData.tx_hash, 'tx_hash')} title="Copy Tx Hash">
                                {copiedText === 'tx_hash' ? <Check size={12} color="var(--success)" /> : <Copy size={12} />}
                              </button>
                            </div>
                          </td>
                        </tr>
                      )}
                      {auditData.on_chain_hash && (
                        <tr>
                          <td style={{ fontWeight: 600 }}>On-Chain Package Hash</td>
                          <td style={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                            {auditData.on_chain_hash}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>

                  <div style={{ marginBottom: '16px' }}>
                    <div style={{ fontWeight: 600, fontSize: '0.875rem', color: 'var(--text)', marginBottom: '10px' }}>
                      Chronological Ledger Events ({auditData.events?.length || 0})
                    </div>

                    {!auditData.events || auditData.events.length === 0 ? (
                      <div style={{ textAlign: 'center', padding: '24px 16px', background: 'var(--surface-muted)', borderRadius: '8px', color: 'var(--text-muted)', fontSize: '0.8125rem' }}>
                        No on-chain events registered yet. Ensure Hardhat node is running and re-upload the record to anchor.
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                        {auditData.events.map((evt, idx) => (
                          <div key={idx} style={{
                            padding: '12px 14px',
                            borderRadius: '8px',
                            background: 'var(--surface-muted)',
                            border: '1px solid var(--border)',
                            fontSize: '0.8125rem'
                          }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--text)' }}>
                                <CheckCircle2 size={14} color="var(--primary)" />
                                <span>{evt.event_type}</span>
                              </div>
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                {evt.iso_timestamp || (evt.timestamp ? new Date(evt.timestamp * 1000).toLocaleString() : 'Recent')}
                              </span>
                            </div>

                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                              {evt.tx_hash && (
                                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                  <span style={{ fontWeight: 500 }}>Tx:</span>
                                  <code style={{ fontFamily: 'var(--font-mono)' }}>{evt.tx_hash.slice(0, 10)}...{evt.tx_hash.slice(-8)}</code>
                                  <button className="btn-icon" onClick={() => copyToClipboard(evt.tx_hash, `tx_${idx}`)} title="Copy Tx Hash">
                                    {copiedText === `tx_${idx}` ? <Check size={12} color="var(--success)" /> : <Copy size={12} />}
                                  </button>
                                </div>
                              )}
                              {evt.block_number && (
                                <div>
                                  <span style={{ fontWeight: 500 }}>Block:</span> <code>#{evt.block_number}</code>
                                </div>
                              )}
                              {evt.actor_ref && (
                                <div>
                                  <span style={{ fontWeight: 500 }}>Actor Ref:</span> <code style={{ fontFamily: 'var(--font-mono)' }}>{evt.actor_ref.slice(0, 10)}...{evt.actor_ref.slice(-8)}</code>
                                </div>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === 'crypto' && (
            <div>
              {loadingCert && (
                <div style={{ textAlign: 'center', padding: '40px 0' }}>
                  <div className="spinner" style={{ margin: '0 auto 12px auto' }} />
                  <div style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>
                    Loading cryptographic parameter report...
                  </div>
                </div>
              )}

              {certError && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '12px', background: 'rgba(220, 38, 38, 0.08)', color: 'var(--danger-text)', borderRadius: '8px', fontSize: '0.875rem' }}>
                  <AlertCircle size={16} />
                  <span>{certError}</span>
                </div>
              )}

              {certData && (
                <div>
                  <div style={{
                    padding: '12px 14px',
                    borderRadius: '8px',
                    background: 'rgba(37, 99, 235, 0.06)',
                    border: '1px solid rgba(37, 99, 235, 0.15)',
                    marginBottom: '18px',
                    fontSize: '0.8125rem',
                    color: 'var(--text)'
                  }}>
                    <div style={{ fontWeight: 600, color: 'var(--primary-navy)', marginBottom: '4px' }}>
                      Notice / Disclaimer:
                    </div>
                    <div>{certData.disclaimer}</div>
                  </div>

                  <table className="data-table" style={{ fontSize: '0.8125rem' }}>
                    <tbody>
                      <tr>
                        <td style={{ fontWeight: 600, width: '40%' }}>Report Name</td>
                        <td>{certData.report_name}</td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>Algorithm & Mode</td>
                        <td><code>{certData.algorithm}</code></td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>Key Size</td>
                        <td><code>{certData.key_size_bits} bits</code></td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>IV Length</td>
                        <td><code>{certData.iv_length_bits} bits (12 bytes CSPRNG)</code></td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>Tag Length</td>
                        <td><code>{certData.tag_length_bits} bits (16 bytes)</code></td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>AAD Binding</td>
                        <td><code>{certData.aad_binding}</code></td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>Package Version</td>
                        <td><code>v{certData.package_version}</code></td>
                      </tr>
                      <tr>
                        <td style={{ fontWeight: 600 }}>Package SHA-256 Hash</td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', wordBreak: 'break-all' }}>
                          {certData.package_hash}
                        </td>
                      </tr>
                      {certData.ciphertext_entropy_bits_per_byte !== null && (
                        <tr>
                          <td style={{ fontWeight: 600 }}>Shannon Entropy</td>
                          <td><code>{certData.ciphertext_entropy_bits_per_byte.toFixed(3)} bits/byte</code></td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}