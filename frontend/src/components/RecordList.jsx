import React, { useState } from 'react';
import {
  FileText,
  Image,
  Lock,
  Copy,
  Check,
  Download,
  ShieldCheck,
  Search,
  Eye,
  QrCode,
  Trash2,
  Filter,
  X,
  KeyRound,
  Database
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { formatBytes, formatDoctorName, formatRemainingCountdown, parseExpiresAtMs } from '../utils/formatters';
import { getRecordKey, removeRecordKey } from '../utils/keyVault';
import { decryptPackage, canonicalize, sha256Hex } from '../utils/crypto';
import { AlertBanner, EmptyState, Modal, ConfirmModal } from './ui';

export default function RecordList({ records = [], onRefresh, onOpenBackup, onInspectRecord, onShareRecord, onViewDoctorAccess, nowMs = Date.now() }) {
  const { user } = useAuth();
  const { showToast } = useToast();
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState('all');
  const [copiedId, setCopiedId] = useState(null);
  const [decryptingId, setDecryptingId] = useState(null);
  const [decryptError, setDecryptError] = useState(null);

  const [reportModalRecord, setReportModalRecord] = useState(null);
  const [reportData, setReportData] = useState(null);
  const [loadingReport, setLoadingReport] = useState(false);
  const [reportError, setReportError] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [confirmDeleteRec, setConfirmDeleteRec] = useState(null);

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
    setCopiedId(text);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const handleDeleteRecord = (rec) => {
    setConfirmDeleteRec(rec);
  };

  const executeDeleteRecord = async () => {
    const rec = confirmDeleteRec;
    if (!rec) {
      return;
    }
    setDeletingId(rec.id);
    try {
      await apiClient.delete(`/records/${rec.id}`);
      try {
        await removeRecordKey(rec.id);
      } catch (err) {
      }
      setConfirmDeleteRec(null);
      if (onRefresh) {
        onRefresh();
      }
      showToast('Record removed from archive.', 'success');
    } catch (err) {
      showToast(`Failed to delete record: ${err.response?.data?.detail || err.message}`, 'error');
    } finally {
      setDeletingId(null);
    }
  };

  const handleOpenCertificate = async (rec) => {
    setReportModalRecord(rec);
    setLoadingReport(true);
    setReportError(null);
    setReportData(null);

    try {
      const data = await apiClient.get(`/records/${rec.id}/certificate`);
      setReportData(data);
    } catch (err) {
      setReportError(err.response?.data?.detail || err.message || 'Failed to retrieve crypto report');
    } finally {
      setLoadingReport(false);
    }
  };

  const handleDecryptDownload = async (rec) => {
    setDecryptingId(rec.id);
    setDecryptError(null);

    try {
      const cryptoKey = await getRecordKey(rec.id, user?.id);
      if (!cryptoKey) {
        throw new Error('Encryption key not found in local browser vault. If browser storage was cleared, restore your vault via .medchain-vault.json.');
      }

      const recDetails = await apiClient.get(`/records/${rec.id}/package`);
      const pkg = recDetails.package;
      if (!pkg) {
        throw new Error('Encrypted package unavailable for this record.');
      }
      if (pkg.record_id !== rec.id) {
        throw new Error('Package/record mismatch: server returned a package bound to a different record.');
      }

      const expectedHash = rec.package_hash || recDetails.package_hash;
      if (expectedHash) {
        const computedHash = await sha256Hex(canonicalize(pkg));
        if (computedHash.toLowerCase() !== expectedHash.toLowerCase()) {
          throw new Error(`Integrity hash mismatch: Computed ${computedHash} != Declared ${expectedHash}`);
        }
      }

      const plaintextBytes = await decryptPackage(pkg, cryptoKey);

      let mimeType = rec.file_type;
      if (!mimeType || mimeType === 'application/octet-stream') {
        const fname = (rec.filename || '').toLowerCase();
        if (fname.endsWith('.pdf')) mimeType = 'application/pdf';
        else if (fname.endsWith('.png')) mimeType = 'image/png';
        else if (fname.endsWith('.jpg') || fname.endsWith('.jpeg')) mimeType = 'image/jpeg';
        else mimeType = 'application/pdf';
      }
      const blob = new Blob([plaintextBytes], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      let downloadName = rec.filename || `record-${rec.id.slice(0, 8)}.pdf`;
      if (!downloadName.includes('.')) {
        downloadName += mimeType.includes('png') ? '.png' : mimeType.includes('jpeg') ? '.jpg' : '.pdf';
      }
      a.download = downloadName;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    } catch (err) {
      setDecryptError(`Record ${rec.id.slice(0, 8)}: ${err.message}`);
    } finally {
      setDecryptingId(null);
    }
  };

  const filteredRecords = records.filter((rec) => {
    const matchesSearch =
      (rec.filename || '').toLowerCase().includes(searchTerm.toLowerCase()) ||
      (rec.id || '').toLowerCase().includes(searchTerm.toLowerCase()) ||
      (rec.ipfs_cid || '').toLowerCase().includes(searchTerm.toLowerCase());

    if (!matchesSearch) return false;
    if (filterType === 'all') return true;
    if (filterType === 'pdf') return (rec.file_type || '').includes('pdf');
    if (filterType === 'image') return (rec.file_type || '').includes('image');
    return true;
  });

  return (
    <div className="records-archive-card">
      <div className="records-archive-header">
        <div className="records-title-group">
          <div className="icon-badge icon-badge-primary" style={{ width: '40px', height: '40px', borderRadius: '10px' }} aria-hidden="true">
            <Lock size={19} />
          </div>
          <div className="records-title-meta">
            <div className="records-title-row">
              <h3 className="records-heading">Patient Encrypted Records</h3>
              <span className="records-count-pill tabular-nums" aria-label={`${filteredRecords.length} records`}>
                ({filteredRecords.length})
              </span>
            </div>
            <div className="records-subtitle">
              Client-side AES-256-GCM vault &amp; IPFS encrypted archive
            </div>
          </div>
        </div>

        <div className="header-toolbar">
          <div className="search-input-wrap">
            <Search size={16} className="search-input-icon" aria-hidden="true" />
            <input
              type="text"
              aria-label="Search encrypted health records"
              placeholder="Search by name, UUID, CID..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="input-field"
            />
            {searchTerm && (
              <button
                type="button"
                className="search-clear-btn"
                onClick={() => setSearchTerm('')}
                aria-label="Clear search"
                title="Clear search"
              >
                <X size={13} aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="filter-select-wrap">
            <Filter size={15} className="filter-select-icon" aria-hidden="true" />
            <select
              aria-label="Filter record file type"
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              className="input-field"
            >
              <option value="all">All Files</option>
              <option value="pdf">PDF Documents</option>
              <option value="image">PNG / JPEG</option>
            </select>
          </div>
        </div>
      </div>

      <div className="records-archive-body">
        {decryptError && (
          <AlertBanner
            variant="danger"
            style={{ marginBottom: '16px' }}
            action={
              decryptError.includes('vault') && onOpenBackup ? (
                <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenBackup}>
                  Open Vault Backup
                </button>
              ) : null
            }
          >
            {decryptError}
          </AlertBanner>
        )}

        {filteredRecords.length === 0 ? (
          <EmptyState
            icon={FileText}
            iconTone="teal"
            title="No health records found"
            description={
              searchTerm || filterType !== 'all'
                ? 'No encrypted records match your current search or file filter.'
                : 'Upload your first clinical record above to store it with client-side encryption.'
            }
            action={
              (searchTerm || filterType !== 'all') ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    setSearchTerm('');
                    setFilterType('all');
                  }}
                >
                  <X size={14} aria-hidden="true" />
                  <span>Reset Search &amp; Filter</span>
                </button>
              ) : null
            }
          >
            {!(searchTerm || filterType !== 'all') && (
              <div className="empty-state-badges">
                <span className="badge badge-teal">
                  <Lock size={12} aria-hidden="true" />
                  <span>AES-256-GCM</span>
                </span>
                <span className="badge badge-primary">
                  <KeyRound size={12} aria-hidden="true" />
                  <span>Client Vault Custody</span>
                </span>
                <span className="badge badge-neutral">
                  <Database size={12} aria-hidden="true" />
                  <span>IPFS SHA-256</span>
                </span>
              </div>
            )}
          </EmptyState>
        ) : (
        <div className="table-responsive">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Document</th>
                <th scope="col">Record ID</th>
                <th scope="col">IPFS CID</th>
                <th scope="col">Size</th>
                <th scope="col">Encryption</th>
                <th scope="col">Doctor Access</th>
                <th scope="col">Uploaded</th>
                <th scope="col" style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredRecords.map((rec) => {
                const isPdf = (rec.file_type || '').includes('pdf');
                const isLocalBackend = rec.storage_backend === 'local';
                return (
                  <tr key={rec.id}>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                        <div className={`icon-badge ${isPdf ? 'icon-badge-danger' : 'icon-badge-primary'}`} style={{ width: '34px', height: '34px', borderRadius: 'var(--radius-sm)' }} aria-hidden="true">
                          {isPdf ? <FileText size={16} /> : <Image size={16} />}
                        </div>
                        <div>
                          <div style={{ fontWeight: 700, color: 'var(--text)' }}>
                            {rec.filename}
                          </div>
                          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                            {rec.file_type}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <code className="mono-code">
                          {rec.id ? `${rec.id.slice(0, 8)}...${rec.id.slice(-4)}` : 'N/A'}
                        </code>
                        <button
                          type="button"
                          className="btn-icon"
                          onClick={() => copyToClipboard(rec.id)}
                          title="Copy UUID"
                          aria-label={`Copy record UUID ${rec.id}`}
                        >
                          {copiedId === rec.id ? <Check size={14} color="var(--success)" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                        </button>
                      </div>
                    </td>
                    <td>
                      {rec.ipfs_cid ? (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span className={`badge ${isLocalBackend ? 'badge-neutral' : 'badge-teal'}`} style={{ fontSize: '0.6875rem', padding: '2px 7px' }}>
                            {isLocalBackend ? 'Local CID' : 'IPFS'}
                          </span>
                          <code className="mono-code">
                            {`${rec.ipfs_cid.slice(0, 6)}...${rec.ipfs_cid.slice(-4)}`}
                          </code>
                          <button
                            type="button"
                            className="btn-icon"
                            onClick={() => copyToClipboard(rec.ipfs_cid)}
                            title="Copy IPFS CID"
                            aria-label={`Copy IPFS CID ${rec.ipfs_cid}`}
                          >
                            {copiedId === rec.ipfs_cid ? <Check size={14} color="var(--success)" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                          </button>
                        </div>
                      ) : (
                        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Pending</span>
                      )}
                    </td>
                    <td className="tabular-nums" style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)' }}>
                      {formatBytes(rec.file_size)}
                    </td>
                    <td>
                      <span className="badge badge-teal">
                        <Lock size={12} aria-hidden="true" />
                        <span>AES-256-GCM</span>
                      </span>
                    </td>
                    <td>
                      {(() => {
                        const stdEnvs = (rec.key_envelopes || []).map((env) => ({
                          id: `std:${env.recipient_user_id}`,
                          name: formatDoctorName(env.recipient_name || 'Doctor'),
                          status: env.effective_status || env.status || 'active',
                          expiresAt: env.expires_at_epoch || env.expires_at,
                          accessCount: env.access_count || 0,
                          isEmergency: false
                        }));
                        const emGrants = (rec.emergency_grants || []).map((em) => ({
                          id: `em:${em.grant_id || em.doctor_id}`,
                          name: formatDoctorName(em.doctor_name || 'Doctor'),
                          status: em.status || 'active',
                          expiresAt: em.expires_at_epoch || em.expires_at,
                          accessCount: em.access_count || 0,
                          isEmergency: true
                        }));
                        const combined = [...stdEnvs, ...emGrants];
                        if (combined.length === 0) {
                          return (
                            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                              Owner Only
                            </span>
                          );
                        }
                        return (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', alignItems: 'flex-start' }}>
                            {combined.map((entry) => {
                              const expMs = parseExpiresAtMs(entry.expiresAt);
                              const isExpired = entry.status === 'expired' || (entry.status === 'active' && expMs !== null && nowMs >= expMs);
                              const isRevoked = entry.status === 'revoked';
                              const isActive = entry.status === 'active' && !isExpired;
                              const countdown = isActive ? formatRemainingCountdown(entry.expiresAt, nowMs) : null;
                              const badgeClass = isActive
                                ? (entry.isEmergency ? 'badge-danger' : 'badge-success')
                                : (isRevoked ? 'badge-danger' : 'badge-warning');
                              const statusSuffix = isActive
                                ? (countdown ? ` · ${countdown}` : ' · Active')
                                : (isRevoked ? ' · Revoked' : ' · Disabled');
                              return (
                                <button
                                  key={entry.id}
                                  type="button"
                                  onClick={() => onViewDoctorAccess && onViewDoctorAccess(rec)}
                                  className={`badge ${badgeClass}`}
                                  style={{ cursor: onViewDoctorAccess ? 'pointer' : 'default', border: 'none' }}
                                  title="View doctor access & activity log"
                                >
                                  <span>
                                    {entry.isEmergency ? 'ER: ' : ''}{entry.name}{statusSuffix}
                                    {entry.accessCount > 0 ? ` (${entry.accessCount}x)` : ''}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        );
                      })()}
                    </td>
                    <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                      {(rec.uploaded_at || rec.created_at) ? new Date(rec.uploaded_at || rec.created_at).toLocaleDateString() : 'Recent'}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="action-row" style={{ justifyContent: 'flex-end' }}>
                        {onInspectRecord && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => onInspectRecord(rec)}
                            title="Open Record Inspector Drawer"
                          >
                            <Eye size={14} aria-hidden="true" />
                            <span>Inspect</span>
                          </button>
                        )}
                        {onShareRecord && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => onShareRecord(rec)}
                            title="Share Record ID & QR Code"
                          >
                            <QrCode size={14} aria-hidden="true" />
                            <span>Share QR</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleOpenCertificate(rec)}
                          title="View Crypto Parameter Report"
                        >
                          <ShieldCheck size={14} aria-hidden="true" />
                          <span>Report</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleDecryptDownload(rec)}
                          disabled={decryptingId === rec.id}
                          title="Decrypt with Local Vault Key & Download"
                        >
                          <Download size={14} aria-hidden="true" />
                          <span>{decryptingId === rec.id ? 'Decrypting...' : 'Download'}</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm"
                          onClick={() => handleDeleteRecord(rec)}
                          disabled={deletingId === rec.id}
                          title="Permanently Delete Record"
                        >
                          <Trash2 size={14} aria-hidden="true" />
                          <span>{deletingId === rec.id ? 'Deleting...' : 'Delete'}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        )}
      </div>

      <Modal
        isOpen={Boolean(reportModalRecord)}
        onClose={() => setReportModalRecord(null)}
        title="Crypto Parameter Report"
        titleId="crypto-report-modal-title"
        icon={ShieldCheck}
        iconTone="primary"
        maxWidth="640px"
        footer={
          <button type="button" className="btn btn-secondary" onClick={() => setReportModalRecord(null)}>
            Close
          </button>
        }
      >
        {loadingReport ? (
          <div style={{ padding: '32px', textAlign: 'center' }}>
            <div className="spinner" style={{ margin: '0 auto 12px auto' }} />
            <div style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>Retrieving parameters...</div>
          </div>
        ) : reportError ? (
          <AlertBanner variant="danger">{reportError}</AlertBanner>
        ) : reportData ? (
          <div className="dashboard-stack" style={{ gap: '16px' }}>
            <div className="detail-tile">
              <span className="profile-field-label">Target Record ID</span>
              <code className="mono-code" style={{ overflowWrap: 'anywhere' }}>{reportData.record_id}</code>
            </div>

            <div className="form-grid-2">
              <div className="detail-tile">
                <span className="profile-field-label">Cipher Algorithm</span>
                <div className="profile-view-value" style={{ fontWeight: 700 }}>
                  {reportData.algorithm || 'AES-256-GCM'} ({reportData.key_size_bits || 256}-bit)
                </div>
              </div>
              <div className="detail-tile">
                <span className="profile-field-label">IV Length</span>
                <div className="profile-view-value" style={{ fontWeight: 700 }}>
                  {reportData.iv_length_bits || 96}-bit ({Math.round((reportData.iv_length_bits || 96) / 8)} bytes CSPRNG)
                </div>
              </div>
              <div className="detail-tile">
                <span className="profile-field-label">AAD Binding</span>
                <div className="profile-view-value" style={{ fontWeight: 700 }}>
                  {reportData.aad_binding || 'UTF-8 record_id'}
                </div>
              </div>
              <div className="detail-tile">
                <span className="profile-field-label">Ciphertext Entropy</span>
                <div className="profile-view-value tabular-nums" style={{ fontWeight: 700 }}>
                  {reportData.ciphertext_entropy_bits_per_byte ?? '—'} bits/byte
                </div>
              </div>
            </div>

            <AlertBanner variant="warning" title="Disclaimer">
              {reportData.disclaimer || 'Self-generated parameter disclosure for educational/capstone evaluation. Not an official NIST compliance certification.'}
            </AlertBanner>
          </div>
        ) : null}
      </Modal>

      <ConfirmModal
        isOpen={Boolean(confirmDeleteRec)}
        onClose={() => setConfirmDeleteRec(null)}
        onConfirm={executeDeleteRecord}
        title="Delete Health Record"
        message={`Are you sure you want to permanently delete "${confirmDeleteRec?.filename || confirmDeleteRec?.id || 'this record'}"?`}
        confirmLabel="Delete Record"
        variant="danger"
        busy={Boolean(deletingId)}
      />
    </div>
  );
}
