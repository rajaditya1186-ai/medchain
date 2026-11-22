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
  AlertCircle, 
  X, 
  Eye,
  Database,
  QrCode,
  Trash2
} from 'lucide-react';
import { apiClient } from '../api/client';
import { formatBytes } from '../utils/formatters';
import { getRecordKey, removeRecordKey } from '../utils/keyVault';
import { decryptPackage } from '../utils/crypto';

export default function RecordList({ records = [], onRefresh, onOpenBackup, onInspectRecord, onShareRecord }) {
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

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
    setCopiedId(text);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const handleDeleteRecord = async (rec) => {
    if (!window.confirm(`Are you sure you want to permanently delete "${rec.filename || rec.id}"?`)) {
      return;
    }
    setDeletingId(rec.id);
    try {
      await apiClient.delete(`/records/${rec.id}`);
      try {
        await removeRecordKey(rec.id);
      } catch (err) {
        console.error(err);
      }
      if (onRefresh) {
        onRefresh();
      }
    } catch (err) {
      alert(`Failed to delete record: ${err.response?.data?.detail || err.message}`);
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
      const cryptoKey = await getRecordKey(rec.id);
      if (!cryptoKey) {
        throw new Error('Encryption key not found in local browser vault. If browser storage was cleared, restore your vault via .medchain-vault.json.');
      }

      const recDetails = await apiClient.get(`/records/${rec.id}`);
      const pkg = recDetails.package;
      if (!pkg) {
        throw new Error('Encrypted package unavailable for this record.');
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
      URL.revokeObjectURL(url);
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
    <div className="card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '14px' }}>
        <div className="card-title">
          <Lock size={20} color="var(--primary)" />
          <span>Patient Encrypted Records ({filteredRecords.length})</span>
        </div>

        <div style={{ display: 'flex', gap: '10px', alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ position: 'relative' }}>
            <Search size={16} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input
              type="text"
              placeholder="Search by name, UUID, CID..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="input-field"
              style={{ paddingLeft: '36px', height: '38px', fontSize: '0.8125rem', width: '240px' }}
            />
          </div>

          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="input-field"
            style={{ height: '38px', fontSize: '0.8125rem', width: '140px' }}
          >
            <option value="all">All Files</option>
            <option value="pdf">PDF Documents</option>
            <option value="image">PNG / JPEG</option>
          </select>
        </div>
      </div>

      {decryptError && (
        <div className="alert alert-danger" style={{ marginBottom: '16px', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertCircle size={16} style={{ flexShrink: 0 }} />
            <span>{decryptError}</span>
          </div>
          {decryptError.includes('vault') && onOpenBackup && (
            <button className="btn btn-secondary" style={{ padding: '4px 10px', fontSize: '0.75rem' }} onClick={onOpenBackup}>
              Open Vault Backup
            </button>
          )}
        </div>
      )}

      {filteredRecords.length === 0 ? (
        <div style={{ padding: '48px 24px', textAlign: 'center', background: '#F8FAFC', borderRadius: 'var(--radius-md)', border: '1px solid var(--border)' }}>
          <div className="icon-badge icon-badge-teal" style={{ margin: '0 auto 14px auto' }}>
            <FileText size={24} />
          </div>
          <div style={{ fontFamily: 'var(--font-heading)', fontWeight: 700, color: 'var(--text)', marginBottom: '4px', fontSize: '1.05rem' }}>
            No health records found
          </div>
          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
            {searchTerm || filterType !== 'all' ? 'Try adjusting your search criteria.' : 'Upload your first clinical record above to store it with client-side encryption.'}
          </div>
        </div>
      ) : (
        <div className="table-responsive">
          <table className="data-table">
            <thead>
              <tr>
                <th>Document</th>
                <th>Record ID</th>
                <th>IPFS CID</th>
                <th>Size</th>
                <th>Encryption</th>
                <th>Uploaded</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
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
                        <div style={{
                          width: '34px',
                          height: '34px',
                          borderRadius: 'var(--radius-sm)',
                          background: isPdf ? 'var(--danger-light)' : 'var(--primary-light)',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          color: isPdf ? 'var(--danger-text)' : 'var(--primary)',
                          border: isPdf ? '1px solid rgba(239, 68, 68, 0.2)' : '1px solid rgba(37, 99, 235, 0.2)'
                        }}>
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
                        <code style={{ fontSize: '0.75rem', background: '#F1F5F9', padding: '3px 7px', borderRadius: 'var(--radius-xs)', border: '1px solid #E2E8F0' }}>
                          {rec.id ? `${rec.id.slice(0, 8)}...${rec.id.slice(-4)}` : 'N/A'}
                        </code>
                        <button
                          className="btn-icon"
                          onClick={() => copyToClipboard(rec.id)}
                          title="Copy UUID"
                        >
                          {copiedId === rec.id ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                        </button>
                      </div>
                    </td>
                    <td>
                      {rec.ipfs_cid ? (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span className={`badge ${isLocalBackend ? 'badge-neutral' : 'badge-teal'}`} style={{ fontSize: '0.6875rem', padding: '2px 7px' }}>
                            {isLocalBackend ? 'Local CID' : 'IPFS'}
                          </span>
                          <code style={{ fontSize: '0.75rem', background: '#F1F5F9', padding: '3px 7px', borderRadius: 'var(--radius-xs)', border: '1px solid #E2E8F0' }}>
                            {`${rec.ipfs_cid.slice(0, 6)}...${rec.ipfs_cid.slice(-4)}`}
                          </code>
                          <button
                            className="btn-icon"
                            onClick={() => copyToClipboard(rec.ipfs_cid)}
                            title="Copy IPFS CID"
                          >
                            {copiedId === rec.ipfs_cid ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                          </button>
                        </div>
                      ) : (
                        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Pending</span>
                      )}
                    </td>
                    <td style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)' }} className="tabular-nums">
                      {formatBytes(rec.file_size)}
                    </td>
                    <td>
                      <span className="badge badge-teal" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                        <Lock size={12} />
                        <span>AES-256-GCM</span>
                      </span>
                    </td>
                    <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                      {rec.created_at ? new Date(rec.created_at).toLocaleDateString() : 'Recent'}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: '6px' }}>
                        {onInspectRecord && (
                          <button
                            className="btn btn-primary"
                            style={{ padding: '6px 12px', fontSize: '0.75rem' }}
                            onClick={() => onInspectRecord(rec)}
                            title="Open Record Inspector Drawer"
                          >
                            <Eye size={14} />
                            <span>Inspect</span>
                          </button>
                        )}
                        {onShareRecord && (
                          <button
                            className="btn btn-secondary"
                            style={{ padding: '6px 12px', fontSize: '0.75rem' }}
                            onClick={() => onShareRecord(rec)}
                            title="Share Record ID & QR Code"
                          >
                            <QrCode size={14} />
                            <span>Share QR</span>
                          </button>
                        )}
                        <button
                          className="btn btn-secondary"
                          style={{ padding: '6px 12px', fontSize: '0.75rem' }}
                          onClick={() => handleOpenCertificate(rec)}
                          title="View Crypto Parameter Report"
                        >
                          <ShieldCheck size={14} />
                          <span>Report</span>
                        </button>
                        <button
                          className="btn btn-secondary"
                          style={{ padding: '6px 10px', fontSize: '0.75rem' }}
                          onClick={() => handleDecryptDownload(rec)}
                          disabled={decryptingId === rec.id}
                          title="Decrypt with Local Vault Key & Download"
                        >
                          <Download size={14} />
                          <span>{decryptingId === rec.id ? 'Decrypting...' : 'Download'}</span>
                        </button>
                        <button
                          className="btn btn-secondary"
                          style={{ padding: '6px 10px', fontSize: '0.75rem', color: 'var(--danger-text)', borderColor: 'rgba(239, 68, 68, 0.3)' }}
                          onClick={() => handleDeleteRecord(rec)}
                          disabled={deletingId === rec.id}
                          title="Permanently Delete Record"
                        >
                          <Trash2 size={14} />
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

      {reportModalRecord && (
        <div className="modal-backdrop" onClick={() => setReportModalRecord(null)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: '640px' }}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <ShieldCheck size={20} color="var(--primary)" />
                <h2 style={{ fontSize: '1.15rem', fontWeight: 700, margin: 0 }}>
                  Crypto Parameter Report
                </h2>
              </div>
              <button
                className="btn-icon"
                onClick={() => setReportModalRecord(null)}
                aria-label="Close dialog"
              >
                <X size={18} />
              </button>
            </div>

            <div className="modal-body">
              {loadingReport ? (
                <div style={{ padding: '32px', textAlign: 'center' }}>
                  <div className="spinner" style={{ margin: '0 auto 12px auto' }} />
                  <div style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>Retrieving parameters...</div>
                </div>
              ) : reportError ? (
                <div className="alert alert-danger">
                  <AlertCircle size={16} />
                  <span>{reportError}</span>
                </div>
              ) : reportData ? (
                <div>
                  <div style={{ marginBottom: '16px', padding: '12px 14px', background: '#F8FAFC', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '4px' }}>Target Record ID</div>
                    <code style={{ fontSize: '0.8125rem', fontWeight: 600 }}>{reportData.record_id}</code>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '20px' }}>
                    <div style={{ padding: '12px', background: '#F8FAFC', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Cipher Algorithm</div>
                      <div style={{ fontWeight: 700, marginTop: '2px' }}>{reportData.parameters?.cipher_algorithm || 'AES-256-GCM'}</div>
                    </div>
                    <div style={{ padding: '12px', background: '#F8FAFC', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>IV Length</div>
                      <div style={{ fontWeight: 700, marginTop: '2px' }}>{reportData.parameters?.iv_length_bytes || 12} bytes (96-bit CSPRNG)</div>
                    </div>
                    <div style={{ padding: '12px', background: '#F8FAFC', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>AAD Binding</div>
                      <div style={{ fontWeight: 700, marginTop: '2px' }}>{reportData.parameters?.aad_bound ? 'Enforced (UTF-8 record_id)' : 'None'}</div>
                    </div>
                    <div style={{ padding: '12px', background: '#F8FAFC', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Key Custody</div>
                      <div style={{ fontWeight: 700, marginTop: '2px' }}>{reportData.parameters?.key_custody || 'Client Browser IndexedDB'}</div>
                    </div>
                  </div>

                  <div style={{ padding: '12px 16px', background: 'var(--warning-light)', border: '1px solid #FCD34D', borderRadius: 'var(--radius-sm)', fontSize: '0.8125rem', color: 'var(--warning-text)', lineHeight: 1.5 }}>
                    <strong>Disclaimer:</strong> {reportData.disclaimer || 'Self-generated parameter disclosure for educational/capstone evaluation. Not an official NIST compliance certification.'}
                  </div>
                </div>
              ) : null}
            </div>

            <div className="modal-footer">
              <button className="btn btn-secondary" onClick={() => setReportModalRecord(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
