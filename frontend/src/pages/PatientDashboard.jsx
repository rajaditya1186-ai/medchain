import React, { useState, useEffect, useCallback } from 'react';
import { 
  Shield, 
  Lock, 
  KeyRound, 
  Activity, 
  Database, 
  Link as LinkIcon, 
  AlertTriangle, 
  X, 
  Download, 
  Upload, 
  RefreshCw,
  FileText,
  Cpu,
  UserCheck,
  Ban,
  Clock,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  Trash2
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { apiClient } from '../api/client';
import { getKeyVaultCount, listRecordKeys, getRecordKey, clearKeyVault, removeRecordKey } from '../utils/keyVault';
import { exportRawKey, wrapAesKeyWithSpki } from '../utils/crypto';
import RecordUpload from '../components/RecordUpload';
import RecordList from '../components/RecordList';
import RecordInspectorDrawer from '../components/RecordInspectorDrawer';
import CryptoLabPanel from '../components/CryptoLabPanel';
import VaultBackupModal from '../components/VaultBackupModal';
import ShareRecordModal from '../components/ShareRecordModal';

export default function PatientDashboard() {
  const { user } = useAuth();
  const { showToast } = useToast();

  const [activeTab, setActiveTab] = useState('records');
  const [records, setRecords] = useState([]);
  const [loadingRecords, setLoadingRecords] = useState(false);
  const [vaultKeyCount, setVaultKeyCount] = useState(0);
  const [vaultKeys, setVaultKeys] = useState([]);
  const [showKeyWarning, setShowKeyWarning] = useState(() => {
    return sessionStorage.getItem('medchain_dismiss_key_warning') !== 'true';
  });
  const [showBackupModal, setShowBackupModal] = useState(false);
  const [inspectRecord, setInspectRecord] = useState(null);
  const [sharingRecord, setSharingRecord] = useState(null);

  const [accessRequests, setAccessRequests] = useState([]);
  const [loadingRequests, setLoadingRequests] = useState(false);
  const [approvingRequestId, setApprovingRequestId] = useState(null);
  const [selectedExpiryMap, setSelectedExpiryMap] = useState({});

  const [confirmRevokeModal, setConfirmRevokeModal] = useState(null);
  const [revoking, setRevoking] = useState(false);

  const fetchRecords = useCallback(async () => {
    setLoadingRecords(true);
    try {
      const data = await apiClient.get('/records');
      setRecords(data || []);
    } catch (err) {
      showToast(err.response?.data?.detail || 'Failed to load records repository', 'error');
    } finally {
      setLoadingRecords(false);
    }
  }, [showToast]);

  const fetchAccessRequests = useCallback(async () => {
    setLoadingRequests(true);
    try {
      const data = await apiClient.get('/access/requests');
      setAccessRequests(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error(err);
    } finally {
      setLoadingRequests(false);
    }
  }, []);

  const refreshVaultStatus = useCallback(async () => {
    try {
      const count = await getKeyVaultCount();
      setVaultKeyCount(count);
      const keys = await listRecordKeys();
      setVaultKeys(keys);
    } catch (err) {
      console.error(err);
    }
  }, []);

  const handleClearVault = async () => {
    if (!window.confirm('Are you sure you want to clear your local Browser Key Vault? This deletes all AES keys stored in IndexedDB. Make sure you have exported a vault backup first.')) {
      return;
    }
    try {
      await clearKeyVault();
      await refreshVaultStatus();
      showToast('Browser Key Vault successfully cleared.', 'success');
    } catch (err) {
      showToast('Failed to clear vault: ' + (err.message || 'Unknown error'), 'error');
    }
  };

  const handleRemoveSingleKey = async (recordId) => {
    if (!window.confirm(`Permanently remove key for record ${recordId.slice(0, 8)}... from browser vault?`)) {
      return;
    }
    try {
      await removeRecordKey(recordId);
      await refreshVaultStatus();
      showToast(`Key for record ${recordId.slice(0, 8)} removed from vault.`, 'success');
    } catch (err) {
      showToast('Failed to remove key: ' + (err.message || 'Unknown error'), 'error');
    }
  };

  useEffect(() => {
    fetchRecords();
    fetchAccessRequests();
    refreshVaultStatus();
  }, [fetchRecords, fetchAccessRequests, refreshVaultStatus]);

  const dismissWarning = () => {
    setShowKeyWarning(false);
    sessionStorage.setItem('medchain_dismiss_key_warning', 'true');
  };

  const handleUploadSuccess = (uploadResult) => {
    showToast(`Record '${uploadResult.filename}' encrypted and uploaded.`, 'success');
    fetchRecords();
    refreshVaultStatus();
  };

  const calculateExpiryIso = (option = '24h') => {
    const now = new Date();
    if (option === '1h') now.setHours(now.getHours() + 1);
    else if (option === '24h') now.setHours(now.getHours() + 24);
    else if (option === '7d') now.setDate(now.getDate() + 7);
    else if (option === '30d') now.setDate(now.getDate() + 30);
    else now.setHours(now.getHours() + 24);
    return now.toISOString();
  };

  const handleApproveAccess = async (reqItem) => {
    const reqId = reqItem.request_id;
    setApprovingRequestId(reqId);
    try {
      const cryptoKey = await getRecordKey(reqItem.record_id);
      if (!cryptoKey) {
        throw new Error('Record key not found in local browser vault. Please restore your vault from backup.');
      }

      const rawBuffer = await exportRawKey(cryptoKey);
      const rawBytes = new Uint8Array(rawBuffer);

      const doctorKeyData = await apiClient.get(`/users/${reqItem.doctor_id}/public-key`);
      if (!doctorKeyData?.public_key) {
        throw new Error('Doctor has not registered an RSA public key.');
      }

      const wrappedKeyB64 = await wrapAesKeyWithSpki(rawBytes, doctorKeyData.public_key);

      const chosenDuration = selectedExpiryMap[reqId] || '24h';
      const expiresAtIso = calculateExpiryIso(chosenDuration);

      await apiClient.post('/access/approve', {
        record_id: reqItem.record_id,
        doctor_id: reqItem.doctor_id,
        wrapped_key: wrappedKeyB64,
        expires_at: expiresAtIso,
        request_id: reqId
      });

      showToast(`Access approved for ${reqItem.doctor_name || 'Doctor'} (${doctorKeyData.public_key_fingerprint.slice(0, 10)}...)`, 'success');
      await fetchAccessRequests();
      await fetchRecords();
    } catch (err) {
      showToast(err.response?.data?.detail || err.message || 'Approval failed', 'error');
    } finally {
      setApprovingRequestId(null);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!confirmRevokeModal) return;
    const { recordId, doctorId } = confirmRevokeModal;
    setRevoking(true);
    try {
      await apiClient.post('/access/revoke', {
        record_id: recordId,
        doctor_id: doctorId
      });
      showToast('Access grant revoked immediately.', 'success');
      setConfirmRevokeModal(null);
      await fetchAccessRequests();
      await fetchRecords();
    } catch (err) {
      showToast(err.response?.data?.detail || err.message || 'Revocation failed', 'error');
    } finally {
      setRevoking(false);
    }
  };

  const pendingRequests = accessRequests.filter((r) => r.status === 'pending');

  const allActiveGrants = [];
  records.forEach((rec) => {
    const envelopes = rec.key_envelopes || [];
    envelopes.forEach((env) => {
      allActiveGrants.push({
        record_id: rec.id || rec.record_id,
        record_filename: rec.filename,
        doctor_id: env.recipient_user_id,
        doctor_fingerprint: env.recipient_key_fingerprint,
        status: env.status,
        expires_at: env.expires_at,
        created_at: env.created_at,
        blockchain_tx_hash: env.blockchain_tx_hash
      });
    });
  });

  const bentoMetrics = [
    {
      label: 'Total Encrypted Records',
      value: records.length,
      sublabel: 'Client-side AES-256-GCM',
      icon: Lock,
      tone: 'teal'
    },
    {
      label: 'Active Doctor Shares',
      value: allActiveGrants.filter(g => g.status === 'active').length,
      sublabel: 'Verified recipient envelopes',
      icon: Shield,
      tone: 'primary'
    },
    {
      label: 'On-Chain Anchored',
      value: records.filter((r) => Boolean(r.blockchain_tx_hash)).length,
      sublabel: 'Phase 6 ledger transactions',
      icon: LinkIcon,
      tone: 'navy'
    },
    {
      label: 'Key Vault Status',
      value: `${vaultKeyCount} Keys`,
      sublabel: 'IndexedDB medchain_vault',
      icon: KeyRound,
      tone: 'success',
      action: {
        text: 'Backup Vault',
        onClick: () => setShowBackupModal(true)
      }
    }
  ];

  return (
    <div>
      {showKeyWarning && (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '12px 18px',
          borderRadius: '10px',
          background: 'rgba(217, 119, 6, 0.08)',
          border: '1px solid rgba(217, 119, 6, 0.25)',
          color: 'var(--warning-text)',
          marginBottom: '20px',
          fontSize: '0.875rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <AlertTriangle size={18} color="var(--warning)" />
            <span>
              <strong>Key Custody Notice:</strong> Your encryption keys are stored only in this browser. Export an encrypted backup or clearing site data will make your records unreadable.
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button
              className="btn btn-secondary"
              style={{ padding: '4px 10px', fontSize: '0.75rem', borderColor: 'rgba(217, 119, 6, 0.4)' }}
              onClick={() => setShowBackupModal(true)}
            >
              Export Vault Backup
            </button>
            <button className="btn-icon" onClick={dismissWarning} title="Dismiss notice for this session">
              <X size={16} />
            </button>
          </div>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px', marginBottom: '24px' }}>
        {bentoMetrics.map((m, idx) => {
          const Icon = m.icon;
          return (
            <div key={idx} className="card" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '10px' }}>
                  <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', fontWeight: 500 }}>
                    {m.label}
                  </span>
                  <div className={`icon-badge icon-badge-${m.tone}`}>
                    <Icon size={18} />
                  </div>
                </div>
                <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--text)', fontVariantNumeric: 'tabular-nums', marginBottom: '4px' }}>
                  {m.value}
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '6px' }}>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  {m.sublabel}
                </span>
                {m.action && (
                  <button
                    onClick={m.action.onClick}
                    style={{
                      background: 'none',
                      border: 'none',
                      color: 'var(--primary)',
                      fontSize: '0.75rem',
                      fontWeight: 600,
                      cursor: 'pointer',
                      padding: 0
                    }}
                  >
                    {m.action.text} &rarr;
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', marginBottom: '24px' }}>
        <button
          onClick={() => setActiveTab('records')}
          style={{
            padding: '12px 20px',
            background: 'none',
            border: 'none',
            borderBottom: activeTab === 'records' ? '2px solid var(--primary)' : '2px solid transparent',
            color: activeTab === 'records' ? 'var(--primary)' : 'var(--text-muted)',
            fontWeight: 600,
            fontSize: '0.875rem',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px'
          }}
        >
          <FileText size={16} />
          <span>Records Repository</span>
        </button>

        <button
          onClick={() => setActiveTab('access')}
          style={{
            padding: '12px 20px',
            background: 'none',
            border: 'none',
            borderBottom: activeTab === 'access' ? '2px solid var(--primary)' : '2px solid transparent',
            color: activeTab === 'access' ? 'var(--primary)' : 'var(--text-muted)',
            fontWeight: 600,
            fontSize: '0.875rem',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px'
          }}
        >
          <UserCheck size={16} />
          <span>Access Requests {pendingRequests.length > 0 && `(${pendingRequests.length})`}</span>
        </button>

        <button
          onClick={() => setActiveTab('cryptolab')}
          style={{
            padding: '12px 20px',
            background: 'none',
            border: 'none',
            borderBottom: activeTab === 'cryptolab' ? '2px solid var(--primary)' : '2px solid transparent',
            color: activeTab === 'cryptolab' ? 'var(--primary)' : 'var(--text-muted)',
            fontWeight: 600,
            fontSize: '0.875rem',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px'
          }}
        >
          <Cpu size={16} />
          <span>Crypto & Audit Lab</span>
        </button>

        <button
          onClick={() => setActiveTab('vault')}
          style={{
            padding: '12px 20px',
            background: 'none',
            border: 'none',
            borderBottom: activeTab === 'vault' ? '2px solid var(--primary)' : '2px solid transparent',
            color: activeTab === 'vault' ? 'var(--primary)' : 'var(--text-muted)',
            fontWeight: 600,
            fontSize: '0.875rem',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px'
          }}
        >
          <KeyRound size={16} />
          <span>Key Vault & Backup</span>
        </button>
      </div>

      {activeTab === 'records' && (
        <div>
          <RecordUpload
            onUploadSuccess={handleUploadSuccess}
            onError={(msg) => showToast(msg, 'error')}
          />

          <RecordList
            records={records}
            onRefresh={fetchRecords}
            onOpenBackup={() => setShowBackupModal(true)}
            onInspectRecord={(rec) => setInspectRecord(rec)}
            onShareRecord={(rec) => setSharingRecord(rec)}
          />
        </div>
      )}

      {activeTab === 'access' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
              <h2 style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)', margin: 0 }}>
                Pending Doctor Access Requests
              </h2>
              <button
                onClick={fetchAccessRequests}
                className="btn btn-secondary"
                style={{ padding: '6px 12px', fontSize: '0.8125rem', display: 'flex', alignItems: 'center', gap: '6px' }}
              >
                <RefreshCw size={14} className={loadingRequests ? 'spin' : ''} />
                <span>Refresh Requests</span>
              </button>
            </div>

            {loadingRequests ? (
              <div className="card" style={{ padding: '36px', textAlign: 'center', color: 'var(--text-muted)' }}>
                Loading access requests...
              </div>
            ) : pendingRequests.length === 0 ? (
              <div className="card" style={{ padding: '32px', textAlign: 'center', color: 'var(--text-muted)' }}>
                No pending access requests. Share your Record ID or QR code with your doctor to receive requests.
              </div>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '16px' }}>
                {pendingRequests.map((req) => {
                  const reqId = req.request_id;
                  const isApproving = approvingRequestId === reqId;
                  const selectedDuration = selectedExpiryMap[reqId] || '24h';

                  return (
                    <div key={reqId} className="card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                        <div>
                          <div style={{ fontWeight: 600, fontSize: '1rem', color: 'var(--text, #0F172A)' }}>
                            {req.doctor_name || 'Dr. Specialist'}
                          </div>
                          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
                            {req.specialization || 'Clinical Doctor'} · St. Jude Hospital
                          </div>
                        </div>
                        <span className="badge badge-warning" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <Clock size={12} />
                          <span>Pending Approval</span>
                        </span>
                      </div>

                      <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'var(--surface-muted)', fontSize: '0.8125rem', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        <div><strong>Target Record:</strong> {req.record_filename || 'Record'}</div>
                        <div><strong>Reason:</strong> {req.reason || 'Clinical Consultation'}</div>
                        {req.doctor_fingerprint && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '2px' }}>
                            <span style={{ color: 'var(--text-muted)' }}>Key Fingerprint:</span>
                            <code style={{ fontFamily: 'monospace', fontSize: '0.75rem', background: '#FFFFFF', padding: '2px 4px', borderRadius: '4px' }}>
                              {req.doctor_fingerprint.slice(0, 16)}...
                            </code>
                          </div>
                        )}
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <label style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)' }}>
                            Duration:
                          </label>
                          <select
                            value={selectedDuration}
                            onChange={(e) => setSelectedExpiryMap({ ...selectedExpiryMap, [reqId]: e.target.value })}
                            className="form-input"
                            style={{ padding: '4px 8px', fontSize: '0.75rem', width: 'auto' }}
                          >
                            <option value="1h">1 Hour</option>
                            <option value="24h">24 Hours (Default)</option>
                            <option value="7d">7 Days</option>
                            <option value="30d">30 Days (Max)</option>
                          </select>
                        </div>

                        <div style={{ display: 'flex', gap: '8px' }}>
                          <button
                            className="btn btn-primary"
                            style={{ padding: '6px 14px', fontSize: '0.8125rem' }}
                            onClick={() => handleApproveAccess(req)}
                            disabled={isApproving}
                          >
                            <ShieldCheck size={14} />
                            <span>{isApproving ? 'Wrapping Key...' : 'Approve Access'}</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div>
            <h2 style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)', margin: '0 0 14px 0' }}>
              Active & Past Access Grants
            </h2>

            {allActiveGrants.length === 0 ? (
              <div className="card" style={{ padding: '32px', textAlign: 'center', color: 'var(--text-muted)' }}>
                No doctor recipient envelopes granted yet.
              </div>
            ) : (
              <div className="card" style={{ overflow: 'hidden' }}>
                <div className="table-responsive">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Record</th>
                        <th>Doctor Fingerprint</th>
                        <th>Status</th>
                        <th>Expires At</th>
                        <th style={{ textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {allActiveGrants.map((grant, idx) => {
                        const isExpired = grant.expires_at && new Date(grant.expires_at) <= new Date();
                        const isRevoked = grant.status === 'revoked';
                        const isActive = grant.status === 'active' && !isExpired;

                        return (
                          <tr key={idx}>
                            <td>
                              <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                                {grant.record_filename || 'Record'}
                              </div>
                              <code style={{ fontSize: '0.6875rem', fontFamily: 'monospace', color: 'var(--text-muted)' }}>
                                {grant.record_id.slice(0, 8)}...
                              </code>
                            </td>
                            <td>
                              <code style={{ fontFamily: 'monospace', fontSize: '0.75rem', background: 'var(--surface-muted)', padding: '2px 6px', borderRadius: '4px' }}>
                                {grant.doctor_fingerprint ? `${grant.doctor_fingerprint.slice(0, 14)}...` : 'N/A'}
                              </code>
                            </td>
                            <td>
                              {isActive && (
                                <span className="badge badge-success">Active</span>
                              )}
                              {isRevoked && (
                                <span className="badge badge-danger">Revoked</span>
                              )}
                              {isExpired && !isRevoked && (
                                <span className="badge badge-warning">Expired</span>
                              )}
                            </td>
                            <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                              {grant.expires_at ? new Date(grant.expires_at).toLocaleString() : 'N/A'}
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              {isActive && (
                                <button
                                  className="btn btn-secondary"
                                  style={{ padding: '4px 10px', fontSize: '0.75rem', color: 'var(--danger-text)', borderColor: 'var(--danger-text)' }}
                                  onClick={() => setConfirmRevokeModal({
                                    recordId: grant.record_id,
                                    doctorId: grant.doctor_id,
                                    doctorName: 'Doctor',
                                    recordName: grant.record_filename
                                  })}
                                >
                                  <Ban size={12} />
                                  <span>Revoke</span>
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'cryptolab' && (
        <CryptoLabPanel />
      )}

      {activeTab === 'vault' && (
        <div className="card">
          <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div className="card-title">
              <KeyRound size={20} color="var(--primary)" />
              <span>Browser IndexedDB Key Vault (medchain_vault)</span>
            </div>

            <div style={{ display: 'flex', gap: '10px' }}>
              <button className="btn btn-secondary" onClick={() => setShowBackupModal(true)}>
                <Upload size={16} />
                <span>Restore Vault</span>
              </button>
              <button className="btn btn-primary" onClick={() => setShowBackupModal(true)}>
                <Download size={16} />
                <span>Export Vault Backup</span>
              </button>
              {vaultKeys.length > 0 && (
                <button
                  className="btn btn-secondary"
                  style={{ color: 'var(--danger-text)', borderColor: 'rgba(239, 68, 68, 0.3)' }}
                  onClick={handleClearVault}
                >
                  <Trash2 size={16} />
                  <span>Clear Vault</span>
                </button>
              )}
            </div>
          </div>

          <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem', lineHeight: 1.5, marginBottom: '20px' }}>
            MedChain generates symmetric AES-256-GCM encryption keys client-side inside this browser's IndexedDB. Raw keys are never transmitted to the backend server. Use the encrypted backup option to create an off-line, passphrase-protected <code style={{ fontFamily: 'var(--font-mono)' }}>.medchain-vault.json</code> backup.
          </div>

          <div style={{ padding: '16px', borderRadius: '10px', background: 'var(--surface-muted)', border: '1px solid var(--border)', marginBottom: '20px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                  Active Stored Keys: {vaultKeys.length}
                </div>
                <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  Keys bound to local patient health records
                </div>
              </div>
              <button className="btn btn-secondary" style={{ padding: '6px 12px', fontSize: '0.75rem' }} onClick={refreshVaultStatus}>
                <RefreshCw size={14} />
                <span>Refresh Status</span>
              </button>
            </div>
          </div>

          {vaultKeys.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '36px 20px', color: 'var(--text-muted)' }}>
              No keys stored in local vault yet. Upload an encrypted record to populate your key store.
            </div>
          ) : (
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Record ID</th>
                    <th>Storage Store</th>
                    <th>Key Algorithm</th>
                    <th>Key Type</th>
                    <th>Created At</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {vaultKeys.map((vk) => (
                    <tr key={vk.record_id}>
                      <td>
                        <code style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8125rem', background: 'var(--surface-muted)', padding: '2px 6px', borderRadius: '4px' }}>
                          {vk.record_id}
                        </code>
                      </td>
                      <td style={{ fontSize: '0.8125rem' }}>IndexedDB / record_keys</td>
                      <td style={{ fontSize: '0.8125rem' }}>AES-GCM-256</td>
                      <td style={{ fontSize: '0.8125rem' }}>Extractable CryptoKey</td>
                      <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                        {vk.created_at ? new Date(vk.created_at).toLocaleString() : 'N/A'}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          className="btn-icon"
                          style={{ color: 'var(--danger-text)' }}
                          onClick={() => handleRemoveSingleKey(vk.record_id)}
                          title="Delete key from local vault"
                        >
                          <Trash2 size={15} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {confirmRevokeModal && (
        <div className="modal-backdrop" onClick={() => setConfirmRevokeModal(null)} role="dialog" aria-modal="true">
          <div className="modal-card" style={{ maxWidth: '480px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: 'rgba(220, 38, 38, 0.1)',
                    color: 'var(--danger-text, #B91C1C)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center'
                  }}
                >
                  <Ban size={20} />
                </div>
                <h2 style={{ fontSize: '1.125rem', fontWeight: 600, margin: 0, color: 'var(--text)' }}>
                  Revoke Doctor Access?
                </h2>
              </div>
              <button className="btn-icon" onClick={() => setConfirmRevokeModal(null)}>
                <X size={20} />
              </button>
            </div>
            <div style={{ padding: '20px 24px', fontSize: '0.875rem', color: 'var(--text, #0F172A)', lineHeight: 1.5 }}>
              <p style={{ margin: '0 0 12px 0' }}>
                You are revoking access for record <strong>{confirmRevokeModal.recordName || 'Clinical Record'}</strong>.
              </p>
              <p style={{ margin: 0, color: 'var(--danger-text, #B91C1C)', fontWeight: 500 }}>
                The doctor will lose access immediately. Data they already opened cannot be recalled.
              </p>
            </div>
            <div className="modal-footer" style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
              <button className="btn btn-secondary" onClick={() => setConfirmRevokeModal(null)}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                style={{ background: 'var(--danger, #DC2626)', borderColor: 'var(--danger, #DC2626)' }}
                onClick={handleConfirmRevoke}
                disabled={revoking}
              >
                {revoking ? 'Revoking...' : 'Confirm Revocation'}
              </button>
            </div>
          </div>
        </div>
      )}

      <ShareRecordModal
        isOpen={!!sharingRecord}
        onClose={() => setSharingRecord(null)}
        record={sharingRecord}
      />

      <VaultBackupModal
        isOpen={showBackupModal}
        onClose={() => setShowBackupModal(false)}
        onVaultUpdated={refreshVaultStatus}
      />

      <RecordInspectorDrawer
        record={inspectRecord}
        isOpen={!!inspectRecord}
        onClose={() => setInspectRecord(null)}
      />
    </div>
  );
}
