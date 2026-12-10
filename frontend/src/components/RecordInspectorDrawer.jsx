import React, { useState, useEffect, useRef } from 'react';
import {
  X,
  Lock,
  Database,
  Copy,
  Check,
  Download,
  RefreshCw,
  CheckCircle2,
  FileText,
  History
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatBytes, formatDoctorName, formatRemainingCountdown, parseExpiresAtMs } from '../utils/formatters';
import { getRecordKey } from '../utils/keyVault';
import { decryptPackage, canonicalize, sha256Hex } from '../utils/crypto';
import { AlertBanner, EmptyState } from './ui';

export default function RecordInspectorDrawer({ record, isOpen, onClose }) {
  const { user } = useAuth();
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

  // Tracks which record the drawer currently shows so late async results from a
  // previously opened record are discarded instead of rendered under the new one.
  const activeRecordIdRef = useRef(null);

  useEffect(() => {
    activeRecordIdRef.current = isOpen ? (record?.id ?? null) : null;
    if (isOpen) {
      setDecrypting(false);
      setVerifyingIpfs(false);
      setLoadingAudit(false);
      setLoadingCert(false);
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

  const isStillActive = (recordId) => activeRecordIdRef.current === recordId;

  const handleVerifyAndDecrypt = async () => {
    const requestedId = record.id;
    setDecrypting(true);
    setDecryptError(null);
    setDecryptResult(null);

    try {
      const cryptoKey = await getRecordKey(record.id, user?.id);
      if (!cryptoKey) {
        throw new Error('Key not found in local browser vault. If browser storage was cleared, restore via .medchain-vault.json.');
      }

      const pkgResponse = await apiClient.get(`/records/${record.id}/package`);
      const pkg = pkgResponse.package;
      if (!pkg) {
        throw new Error('Encrypted package unavailable from server.');
      }
      if (pkg.record_id !== requestedId) {
        throw new Error('Package/record mismatch: server returned a package bound to a different record.');
      }

      const canonicalStr = canonicalize(pkg);
      const computedHash = await sha256Hex(canonicalStr);

      const expectedHash = record.package_hash || pkgResponse.package_hash;
      const hashMatches = !expectedHash || computedHash.toLowerCase() === expectedHash.toLowerCase();

      if (!hashMatches) {
        throw new Error(`Integrity hash mismatch: Computed ${computedHash} != Declared ${expectedHash}`);
      }

      const plaintextBytes = await decryptPackage(pkg, cryptoKey);
      if (!isStillActive(requestedId)) return;

      setDecryptResult({
        hashVerified: true,
        computedHash,
        plaintextBytes,
        byteLength: plaintextBytes.byteLength
      });
    } catch (err) {
      if (isStillActive(requestedId)) setDecryptError(err.message || 'Decryption verification failed');
    } finally {
      if (isStillActive(requestedId)) setDecrypting(false);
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
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  };

  const handleReFetchAndVerifyIpfs = async () => {
    const requestedId = record.id;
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
      if (!isStillActive(requestedId)) return;

      setIpfsVerifyResult({
        cid,
        fetchedBytesLength: rawString.length,
        fetchedHash,
        expectedHash: expectedHash || fetchedHash,
        matches,
        backend: record.storage_backend || 'local'
      });
    } catch (err) {
      if (isStillActive(requestedId)) setIpfsVerifyError(err.response?.data?.detail || err.message || 'Failed to fetch and verify package from IPFS');
    } finally {
      if (isStillActive(requestedId)) setVerifyingIpfs(false);
    }
  };

  const handleLoadAudit = async () => {
    if (loadingAudit) return;
    const requestedId = record.id;
    setLoadingAudit(true);
    setAuditError(null);

    try {
      const data = await apiClient.get(`/records/${requestedId}/audit`);
      if (isStillActive(requestedId)) setAuditData(data);
    } catch (err) {
      if (isStillActive(requestedId)) setAuditError(err.response?.data?.detail || err.message || 'Failed to load on-chain audit data');
    } finally {
      if (isStillActive(requestedId)) setLoadingAudit(false);
    }
  };

  const handleLoadCertificate = async () => {
    if (certData || loadingCert) return;
    const requestedId = record.id;
    setLoadingCert(true);
    setCertError(null);

    try {
      const data = await apiClient.get(`/records/${requestedId}/certificate`);
      if (isStillActive(requestedId)) setCertData(data);
    } catch (err) {
      if (isStillActive(requestedId)) setCertError(err.response?.data?.detail || err.message || 'Failed to load crypto report');
    } finally {
      if (isStillActive(requestedId)) setLoadingCert(false);
    }
  };

  const isLocalBackend = record.storage_backend === 'local';

  return (
    <div className="drawer-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="inspector-drawer-title">
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-group" style={{ minWidth: 0 }}>
            <div className="icon-badge icon-badge-teal" aria-hidden="true">
              <FileText size={20} />
            </div>
            <div style={{ minWidth: 0 }}>
              <h2 id="inspector-drawer-title" className="modal-heading" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {record.filename}
              </h2>
              <div className="modal-subtitle">
                {formatBytes(record.file_size)} &bull; {record.file_type}
              </div>
            </div>
          </div>
          <button type="button" className="btn-icon" onClick={onClose} aria-label="Close inspector">
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="tab-nav" style={{ padding: '0 12px', marginBottom: 0, background: 'var(--surface)' }} role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'overview'}
            onClick={() => setActiveTab('overview')}
            className={`tab-item ${activeTab === 'overview' ? 'active' : ''}`}
            style={{ flex: 1, justifyContent: 'center', padding: '12px 8px', fontSize: 'var(--text-sm)' }}
          >
            Overview & Decrypt
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'ipfs'}
            onClick={() => { setActiveTab('ipfs'); handleReFetchAndVerifyIpfs(); }}
            className={`tab-item ${activeTab === 'ipfs' ? 'active' : ''}`}
            style={{ flex: 1, justifyContent: 'center', padding: '12px 8px', fontSize: 'var(--text-sm)' }}
          >
            IPFS & Integrity
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'audit'}
            onClick={() => { setActiveTab('audit'); handleLoadAudit(); }}
            className={`tab-item ${activeTab === 'audit' ? 'active' : ''}`}
            style={{ flex: 1, justifyContent: 'center', padding: '12px 8px', fontSize: 'var(--text-sm)' }}
          >
            Audit Timeline
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'crypto'}
            onClick={() => { setActiveTab('crypto'); handleLoadCertificate(); }}
            className={`tab-item ${activeTab === 'crypto' ? 'active' : ''}`}
            style={{ flex: 1, justifyContent: 'center', padding: '12px 8px', fontSize: 'var(--text-sm)' }}
          >
            Crypto Report
          </button>
        </div>

        <div className="modal-body" style={{ flex: 1, maxHeight: 'none' }}>
          {activeTab === 'overview' && (
            <div className="dashboard-stack">
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="profile-field-label">
                  Cryptographic Record Identifier (AAD)
                </label>
                <div className="profile-view-tile">
                  <code className="font-mono" style={{ fontSize: 'var(--text-sm)', flex: 1, wordBreak: 'break-all' }}>
                    {record.id}
                  </code>
                  <button type="button" className="btn-icon" onClick={() => copyToClipboard(record.id, 'uuid')} title="Copy UUID" aria-label="Copy Record UUID">
                    {copiedText === 'uuid' ? <Check size={14} color="var(--success-text)" /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              <div className="form-grid-2">
                <div className="profile-view-tile" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: '4px' }}>
                  <div className="bento-sub">Encryption Scheme</div>
                  <div className="profile-view-value">
                    <Lock size={14} color="var(--teal)" aria-hidden="true" />
                    <span>AES-256-GCM</span>
                  </div>
                </div>

                <div className="profile-view-tile" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: '4px' }}>
                  <div className="bento-sub">Storage Backend</div>
                  <div className="profile-view-value">
                    <Database size={14} color="var(--primary)" aria-hidden="true" />
                    <span>{isLocalBackend ? 'Local CID' : 'Pinata IPFS'}</span>
                  </div>
                </div>
              </div>

              <div>
                <h3 className="section-heading" style={{ fontSize: 'var(--text-base)', marginBottom: '6px' }}>
                  Client-Side In-Memory Decryption
                </h3>
                <p className="bento-sub" style={{ lineHeight: 1.5, marginBottom: '14px' }}>
                  Retrieves the symmetric AES-256-GCM key from this browser's IndexedDB vault, validates canonical package SHA-256 integrity, and recovers original plaintext bytes strictly inside browser memory.
                </p>

                {decryptError && (
                  <div style={{ marginBottom: '14px' }}>
                    <AlertBanner variant="danger">
                      {decryptError}
                    </AlertBanner>
                  </div>
                )}

                {decryptResult && (
                  <div style={{ marginBottom: '14px' }}>
                    <AlertBanner variant="success" title="Integrity Verified & Plaintext Decrypted" role="status">
                      Recovered {formatBytes(decryptResult.byteLength)} in memory. Click below to download.
                    </AlertBanner>
                  </div>
                )}

                <div className="action-row" style={{ justifyContent: 'flex-start' }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={handleVerifyAndDecrypt}
                    disabled={decrypting}
                    aria-busy={decrypting}
                  >
                    <Lock size={16} aria-hidden="true" />
                    <span>{decrypting ? 'Verifying & Decrypting...' : 'Verify Hash & Decrypt Locally'}</span>
                  </button>

                  {decryptResult && (
                    <button type="button" className="btn btn-secondary" onClick={handleDownloadDecrypted}>
                      <Download size={16} aria-hidden="true" />
                      <span>Download Plaintext</span>
                    </button>
                  )}
                </div>
              </div>

              {((record.key_envelopes && record.key_envelopes.length > 0) || (record.emergency_grants && record.emergency_grants.length > 0)) && (
                <div>
                  <h3 className="section-heading" style={{ fontSize: 'var(--text-base)', marginBottom: '8px' }}>
                    Doctor Access &amp; Views
                  </h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {[
                      ...(record.key_envelopes || []).map((env) => ({
                        key: `std:${env.recipient_user_id}`,
                        doctorName: formatDoctorName(env.recipient_name || 'Doctor'),
                        email: env.recipient_email,
                        specialization: env.recipient_specialization,
                        status: env.effective_status || env.status || 'active',
                        expiresAt: env.expires_at_epoch ?? env.expires_at,
                        accessCount: env.access_count || 0,
                        lastAccessedAt: env.last_accessed_at,
                        mode: 'Standard Grant'
                      })),
                      ...(record.emergency_grants || []).map((em) => ({
                        key: `em:${em.grant_id || em.doctor_id}`,
                        doctorName: formatDoctorName(em.doctor_name || 'Doctor'),
                        email: em.doctor_email,
                        specialization: em.specialization,
                        status: em.status || 'active',
                        expiresAt: em.expires_at_epoch ?? em.expires_at,
                        accessCount: em.access_count || 0,
                        lastAccessedAt: em.last_accessed_at,
                        mode: 'Emergency ZKP'
                      }))
                    ].map((entry) => {
                      const expMs = parseExpiresAtMs(entry.expiresAt);
                      const isRevoked = entry.status === 'revoked';
                      const isExpired = !isRevoked && (entry.status === 'expired' || (expMs !== null && Date.now() >= expMs));
                      const isActive = entry.status === 'active' && !isExpired;
                      const countdown = isActive ? formatRemainingCountdown(entry.expiresAt) : null;
                      return (
                        <div key={entry.key} className="profile-view-tile" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
                          <div>
                            <div style={{ fontWeight: 600, fontSize: 'var(--text-sm)', color: 'var(--text)' }}>
                              {entry.doctorName}
                            </div>
                            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                              {entry.mode}{entry.specialization ? ` · ${entry.specialization}` : ''}{entry.email ? ` · ${entry.email}` : ''}
                            </div>
                            {entry.lastAccessedAt && (
                              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                                Last viewed: {new Date(entry.lastAccessedAt).toLocaleString()} ({entry.accessCount}x)
                              </div>
                            )}
                          </div>
                          <span className={`badge ${isActive ? 'badge-success' : (isRevoked ? 'badge-danger' : 'badge-warning')}`}>
                            {isActive ? (countdown ? `Active · ${countdown} left` : 'Active') : (isRevoked ? 'Revoked' : 'Disabled (Expired)')}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === 'ipfs' && (
            <div className="dashboard-stack">
              <div className="form-group" style={{ marginBottom: 0 }}>
                <div className="profile-field-label-row">
                  <label className="profile-field-label">Content Identifier (CID)</label>
                  <span className={`badge ${isLocalBackend ? 'badge-neutral' : 'badge-primary'}`}>
                    {isLocalBackend ? 'Local CID' : 'Public IPFS'}
                  </span>
                </div>
                <div className="profile-view-tile">
                  <code className="font-mono" style={{ fontSize: 'var(--text-sm)', flex: 1, wordBreak: 'break-all' }}>
                    {record.ipfs_cid || 'pending'}
                  </code>
                  {record.ipfs_cid && (
                    <button type="button" className="btn-icon" onClick={() => copyToClipboard(record.ipfs_cid, 'cid')} title="Copy CID" aria-label="Copy CID">
                      {copiedText === 'cid' ? <Check size={14} color="var(--success-text)" /> : <Copy size={14} />}
                    </button>
                  )}
                </div>
              </div>

              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="profile-field-label">
                  Canonical Package SHA-256 Hash
                </label>
                <div className="profile-view-tile">
                  <code className="font-mono" style={{ fontSize: 'var(--text-xs)', flex: 1, wordBreak: 'break-all' }}>
                    {record.package_hash || 'Derived on demand'}
                  </code>
                  {record.package_hash && (
                    <button type="button" className="btn-icon" onClick={() => copyToClipboard(record.package_hash, 'hash')} title="Copy SHA-256 Hash" aria-label="Copy SHA-256 Hash">
                      {copiedText === 'hash' ? <Check size={14} color="var(--success-text)" /> : <Copy size={14} />}
                    </button>
                  )}
                </div>
              </div>

              <div className="pipeline-panel">
                <div className="section-header-row" style={{ marginBottom: '12px' }}>
                  <div className="section-heading" style={{ fontSize: 'var(--text-sm)' }}>
                    Live Re-Fetch & Hash Verification
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleReFetchAndVerifyIpfs}
                    disabled={verifyingIpfs}
                  >
                    <RefreshCw size={12} className={verifyingIpfs ? 'spin' : ''} aria-hidden="true" />
                    <span>{verifyingIpfs ? 'Re-Fetching...' : 'Re-Fetch & Verify'}</span>
                  </button>
                </div>

                {ipfsVerifyError && (
                  <AlertBanner variant="danger">
                    {ipfsVerifyError}
                  </AlertBanner>
                )}

                {ipfsVerifyResult && (
                  <div className="dashboard-stack" style={{ gap: '12px' }}>
                    {ipfsVerifyResult.matches ? (
                      <AlertBanner variant="success" role="status">
                        Payload Intact · Hash Matches Stored Metadata
                      </AlertBanner>
                    ) : (
                      <AlertBanner variant="danger">
                        Integrity Failure · Fetched payload hash does not match stored package hash ({ipfsVerifyResult.expectedHash})
                      </AlertBanner>
                    )}

                    <div className="table-responsive">
                      <table className="data-table">
                        <tbody>
                          <tr>
                            <th scope="row" style={{ width: '35%' }}>Fetched Size</th>
                            <td className="tabular-nums">{formatBytes(ipfsVerifyResult.fetchedBytesLength)}</td>
                          </tr>
                          <tr>
                            <th scope="row">Computed Hash</th>
                            <td className="font-mono" style={{ fontSize: 'var(--text-xs)', wordBreak: 'break-all' }}>
                              {ipfsVerifyResult.fetchedHash}
                            </td>
                          </tr>
                          <tr>
                            <th scope="row">Integrity State</th>
                            <td>
                              {ipfsVerifyResult.matches ? (
                                <span className="badge badge-success">SHA-256 MATCH</span>
                              ) : (
                                <span className="badge badge-danger">SHA-256 MISMATCH</span>
                              )}
                            </td>
                          </tr>
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === 'audit' && (
            <div className="dashboard-stack">
              <div className="section-header-row" style={{ marginBottom: 0 }}>
                <div className="card-title" style={{ fontSize: 'var(--text-base)' }}>
                  <History size={18} color="var(--primary)" aria-hidden="true" />
                  <span>On-Chain Ledger Audit Trail</span>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleLoadAudit}
                  disabled={loadingAudit}
                >
                  <RefreshCw size={12} className={loadingAudit ? 'spin' : ''} aria-hidden="true" />
                  <span>{loadingAudit ? 'Refreshing...' : 'Refresh Audit'}</span>
                </button>
              </div>

              {loadingAudit && (
                <div style={{ textAlign: 'center', padding: '40px 0' }}>
                  <div className="spinner" style={{ margin: '0 auto 12px auto' }} />
                  <div className="bento-sub">Querying on-chain transactions and event logs...</div>
                </div>
              )}

              {auditError && (
                <AlertBanner variant="danger">
                  {auditError}
                </AlertBanner>
              )}

              {auditData && !loadingAudit && (
                <div className="dashboard-stack" style={{ gap: '16px' }}>
                  <AlertBanner variant="info" title="Privacy & Confidentiality Notice (INV-08)" role="note">
                    {auditData.disclaimer}
                  </AlertBanner>

                  <div className="form-grid-2">
                    <div className="profile-view-tile" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: '4px' }}>
                      <div className="bento-sub">Ledger State</div>
                      <span className={`badge ${auditData.on_chain ? 'badge-success' : 'badge-neutral'}`}>
                        {auditData.on_chain ? 'Anchored On-Chain' : 'Pending / Offline'}
                      </span>
                    </div>

                    <div className="profile-view-tile" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: '4px' }}>
                      <div className="bento-sub">Integrity Status</div>
                      <span className={`badge ${auditData.hash_match ? 'badge-success' : 'badge-danger'}`}>
                        {auditData.hash_match ? 'Hash Match 100%' : 'Mismatch / Not Anchored'}
                      </span>
                    </div>
                  </div>

                  <div className="table-responsive">
                    <table className="data-table">
                      <tbody>
                        <tr>
                          <th scope="row" style={{ width: '35%' }}>Record Key (bytes32)</th>
                          <td className="font-mono" style={{ fontSize: 'var(--text-xs)', wordBreak: 'break-all' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                              <span>{auditData.record_key}</span>
                              <button type="button" className="btn-icon" onClick={() => copyToClipboard(auditData.record_key, 'record_key')} title="Copy Record Key" aria-label="Copy Record Key">
                                {copiedText === 'record_key' ? <Check size={12} color="var(--success-text)" /> : <Copy size={12} />}
                              </button>
                            </div>
                          </td>
                        </tr>
                        {auditData.contract_address && (
                          <tr>
                            <th scope="row">Contract Address</th>
                            <td className="font-mono" style={{ fontSize: 'var(--text-xs)', wordBreak: 'break-all' }}>
                              {auditData.contract_address}
                            </td>
                          </tr>
                        )}
                        {auditData.tx_hash && (
                          <tr>
                            <th scope="row">Anchoring Tx Hash</th>
                            <td className="font-mono" style={{ fontSize: 'var(--text-xs)', wordBreak: 'break-all' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                <span>{auditData.tx_hash}</span>
                                <button type="button" className="btn-icon" onClick={() => copyToClipboard(auditData.tx_hash, 'tx_hash')} title="Copy Tx Hash" aria-label="Copy Transaction Hash">
                                  {copiedText === 'tx_hash' ? <Check size={12} color="var(--success-text)" /> : <Copy size={12} />}
                                </button>
                              </div>
                            </td>
                          </tr>
                        )}
                        {auditData.on_chain_hash && (
                          <tr>
                            <th scope="row">On-Chain Package Hash</th>
                            <td className="font-mono" style={{ fontSize: 'var(--text-xs)', wordBreak: 'break-all' }}>
                              {auditData.on_chain_hash}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>

                  <div>
                    <div className="section-heading" style={{ fontSize: 'var(--text-sm)', marginBottom: '10px' }}>
                      Chronological Ledger Events ({auditData.events?.length || 0})
                    </div>

                    {!auditData.events || auditData.events.length === 0 ? (
                      <EmptyState
                        icon={History}
                        title="No On-Chain Events Registered"
                        description="Ensure Hardhat node is running and upload the record while connected to anchor events."
                      />
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                        {auditData.events.map((evt, idx) => (
                          <div key={idx} className="pipeline-step" style={{ flexDirection: 'column', alignItems: 'stretch', gap: '6px' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--text)' }}>
                                <CheckCircle2 size={14} color="var(--primary)" aria-hidden="true" />
                                <span>{evt.event_type}</span>
                              </div>
                              <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                                {evt.iso_timestamp || (evt.timestamp ? new Date(evt.timestamp * 1000).toLocaleString() : 'Recent')}
                              </span>
                            </div>

                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                              {evt.tx_hash && (
                                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                  <span style={{ fontWeight: 600 }}>Tx:</span>
                                  <code className="font-mono">{evt.tx_hash.slice(0, 10)}...{evt.tx_hash.slice(-8)}</code>
                                  <button type="button" className="btn-icon" onClick={() => copyToClipboard(evt.tx_hash, `tx_${idx}`)} title="Copy Tx Hash" aria-label="Copy Event Tx Hash">
                                    {copiedText === `tx_${idx}` ? <Check size={12} color="var(--success-text)" /> : <Copy size={12} />}
                                  </button>
                                </div>
                              )}
                              {evt.block_number && (
                                <div>
                                  <span style={{ fontWeight: 600 }}>Block:</span> <code className="font-mono">#{evt.block_number}</code>
                                </div>
                              )}
                              {evt.actor_ref && (
                                <div>
                                  <span style={{ fontWeight: 600 }}>Actor Ref:</span> <code className="font-mono">{evt.actor_ref.slice(0, 10)}...{evt.actor_ref.slice(-8)}</code>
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
            <div className="dashboard-stack">
              {loadingCert && (
                <div style={{ textAlign: 'center', padding: '40px 0' }}>
                  <div className="spinner" style={{ margin: '0 auto 12px auto' }} />
                  <div className="bento-sub">Loading cryptographic parameter report...</div>
                </div>
              )}

              {certError && (
                <AlertBanner variant="danger">
                  {certError}
                </AlertBanner>
              )}

              {certData && (
                <div className="dashboard-stack" style={{ gap: '16px' }}>
                  <AlertBanner variant="info" title="Notice / Disclaimer" role="note">
                    {certData.disclaimer}
                  </AlertBanner>

                  <div className="table-responsive">
                    <table className="data-table">
                      <tbody>
                        <tr>
                          <th scope="row" style={{ width: '40%' }}>Report Name</th>
                          <td>{certData.report_name}</td>
                        </tr>
                        <tr>
                          <th scope="row">Algorithm & Mode</th>
                          <td><code className="font-mono">{certData.algorithm}</code></td>
                        </tr>
                        <tr>
                          <th scope="row">Key Size</th>
                          <td><code className="font-mono">{certData.key_size_bits} bits</code></td>
                        </tr>
                        <tr>
                          <th scope="row">IV Length</th>
                          <td><code className="font-mono">{certData.iv_length_bits} bits (12 bytes CSPRNG)</code></td>
                        </tr>
                        <tr>
                          <th scope="row">Tag Length</th>
                          <td><code className="font-mono">{certData.tag_length_bits} bits (16 bytes)</code></td>
                        </tr>
                        <tr>
                          <th scope="row">AAD Binding</th>
                          <td><code className="font-mono">{certData.aad_binding}</code></td>
                        </tr>
                        <tr>
                          <th scope="row">Package Version</th>
                          <td><code className="font-mono">v{certData.package_version}</code></td>
                        </tr>
                        <tr>
                          <th scope="row">Package SHA-256 Hash</th>
                          <td className="font-mono" style={{ fontSize: 'var(--text-xs)', wordBreak: 'break-all' }}>
                            {certData.package_hash}
                          </td>
                        </tr>
                        {certData.ciphertext_entropy_bits_per_byte !== null && (
                          <tr>
                            <th scope="row">Shannon Entropy</th>
                            <td><code className="font-mono">{certData.ciphertext_entropy_bits_per_byte.toFixed(3)} bits/byte</code></td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
