import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Shield,
  Lock,
  KeyRound,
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
  Trash2,
  Eye,
  Siren
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { apiClient } from '../api/client';
import { getKeyVaultCount, listRecordKeys, getRecordKey, clearKeyVault, removeRecordKey } from '../utils/keyVault';
import { exportRawKey, wrapAesKeyWithSpki, computeSpkiFingerprint } from '../utils/crypto';
import { formatDoctorName, formatRemainingCountdown, formatOperationLabel, parseExpiresAtMs } from '../utils/formatters';
import RecordUpload from '../components/RecordUpload';
import RecordList from '../components/RecordList';
import RecordInspectorDrawer from '../components/RecordInspectorDrawer';
import CryptoLabPanel from '../components/CryptoLabPanel';
import VaultBackupModal from '../components/VaultBackupModal';
import ShareRecordModal from '../components/ShareRecordModal';
import BentoMetrics from '../components/BentoMetrics';
import { TabNav, EmptyState, SkeletonTable, Modal, ConfirmModal } from '../components/ui';

export default function PatientDashboard() {
  const { user } = useAuth();
  const { showToast } = useToast();

  const [activeTab, setActiveTab] = useState('records');
  const [records, setRecords] = useState([]);
  const [recordsLoaded, setRecordsLoaded] = useState(false);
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
  const [accessActivity, setAccessActivity] = useState({ grants: [], access_logs: [] });
  const [loadingActivity, setLoadingActivity] = useState(false);
  const [accessFilterRecordId, setAccessFilterRecordId] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [approvingRequestId, setApprovingRequestId] = useState(null);
  const [selectedExpiryMap, setSelectedExpiryMap] = useState({});

  const [confirmRevokeModal, setConfirmRevokeModal] = useState(null);
  const [revoking, setRevoking] = useState(false);

  const fetchRecords = useCallback(async () => {
    setLoadingRecords(true);
    try {
      const data = await apiClient.get('/records');
      setRecords(data || []);
      setRecordsLoaded(true);
    } catch (err) {
      showToast(err.response?.data?.detail || 'Failed to load records repository', 'error');
    } finally {
      setLoadingRecords(false);
    }
  }, [showToast]);

  const ownedRecordIds = useMemo(
    () => (recordsLoaded ? new Set(records.map((r) => r.id)) : null),
    [records, recordsLoaded]
  );

  const fetchAccessRequests = useCallback(async () => {
    setLoadingRequests(true);
    try {
      const data = await apiClient.get('/access/requests');
      setAccessRequests(Array.isArray(data) ? data : []);
    } catch (err) {
      showToast(err.response?.data?.detail || 'Failed to load access requests', 'error');
    } finally {
      setLoadingRequests(false);
    }
  }, [showToast]);

  const fetchAccessActivity = useCallback(async () => {
    setLoadingActivity(true);
    try {
      const data = await apiClient.get('/access/activity');
      setAccessActivity({
        grants: Array.isArray(data?.grants) ? data.grants : [],
        access_logs: Array.isArray(data?.access_logs) ? data.access_logs : []
      });
    } catch (err) {
      showToast(err.response?.data?.detail || 'Failed to load doctor access activity', 'error');
    } finally {
      setLoadingActivity(false);
    }
  }, [showToast]);

  const refreshVaultStatus = useCallback(async () => {
    try {
      const ownerId = user?.id ?? null;
      const count = await getKeyVaultCount(ownerId, ownedRecordIds);
      setVaultKeyCount(count);
      const keys = await listRecordKeys(ownerId, ownedRecordIds);
      setVaultKeys(keys);
    } catch (err) {
    }
  }, [user?.id, ownedRecordIds]);

  const [vaultConfirmAction, setVaultConfirmAction] = useState(null);
  const [vaultBusy, setVaultBusy] = useState(false);

  const handleClearVault = () => {
    setVaultConfirmAction({ type: 'clear' });
  };

  const handleRemoveSingleKey = (recordId) => {
    setVaultConfirmAction({ type: 'remove', recordId });
  };

  const executeVaultConfirm = async () => {
    if (!vaultConfirmAction) {
      return;
    }
    setVaultBusy(true);
    try {
      if (vaultConfirmAction.type === 'clear') {
        await clearKeyVault(user?.id ?? null, ownedRecordIds);
        await refreshVaultStatus();
        showToast('Browser Key Vault successfully cleared.', 'success');
      } else {
        await removeRecordKey(vaultConfirmAction.recordId);
        await refreshVaultStatus();
        showToast(`Key for record ${vaultConfirmAction.recordId.slice(0, 8)} removed from vault.`, 'success');
      }
      setVaultConfirmAction(null);
    } catch (err) {
      const actionLabel = vaultConfirmAction.type === 'clear' ? 'clear vault' : 'remove key';
      showToast(`Failed to ${actionLabel}: ` + (err.message || 'Unknown error'), 'error');
    } finally {
      setVaultBusy(false);
    }
  };

  useEffect(() => {
    setRecordsLoaded(false);
    fetchRecords();
    fetchAccessRequests();
    fetchAccessActivity();
  }, [user?.id, fetchRecords, fetchAccessRequests, fetchAccessActivity]);

  useEffect(() => {
    if (activeTab !== 'records' && activeTab !== 'access') {
      return undefined;
    }
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(timer);
  }, [activeTab]);

  useEffect(() => {
    if (activeTab !== 'records' && activeTab !== 'access') {
      return undefined;
    }
    const syncTimer = setInterval(() => {
      fetchRecords();
      fetchAccessRequests();
      fetchAccessActivity();
    }, 15000);
    return () => clearInterval(syncTimer);
  }, [activeTab, fetchRecords, fetchAccessRequests, fetchAccessActivity]);

  useEffect(() => {
    if (activeTab === 'access') {
      fetchAccessRequests();
      fetchAccessActivity();
    }
  }, [activeTab, fetchAccessRequests, fetchAccessActivity]);

  useEffect(() => {
    refreshVaultStatus();
  }, [refreshVaultStatus]);

  const dismissWarning = () => {
    setShowKeyWarning(false);
    sessionStorage.setItem('medchain_dismiss_key_warning', 'true');
  };

  const handleUploadSuccess = (uploadResult) => {
    showToast(`Record '${uploadResult.filename}' encrypted and uploaded.`, 'success');
    fetchRecords();
    fetchAccessActivity();
    refreshVaultStatus();
  };

  const calculateExpiryIso = (option = '60m') => {
    const MIN_MS = 60 * 1000;
    const SAFETY_MARGIN_MS = 5 * 1000;
    const durations = { '15m': 15 * MIN_MS, '30m': 30 * MIN_MS, '60m': 60 * MIN_MS };
    const durationMs = durations[option] || (60 * MIN_MS);
    const margin = (!durations[option] || option === '60m') ? SAFETY_MARGIN_MS : 0;
    return new Date(Date.now() + durationMs - margin).toISOString();
  };

  const handleApproveAccess = async (reqItem) => {
    const reqId = reqItem.request_id;
    setApprovingRequestId(reqId);
    try {
      const cryptoKey = await getRecordKey(reqItem.record_id, user?.id);
      if (!cryptoKey) {
        throw new Error('Record key not found in local browser vault. Please restore your vault from backup.');
      }

      const rawBuffer = await exportRawKey(cryptoKey);
      const rawBytes = new Uint8Array(rawBuffer);

      const doctorKeyData = await apiClient.get(`/users/${reqItem.doctor_id}/public-key`);
      if (!doctorKeyData?.public_key) {
        throw new Error('Doctor has not registered an RSA public key.');
      }

      const localFingerprint = (await computeSpkiFingerprint(doctorKeyData.public_key)).toLowerCase();
      const displayedFingerprint = (reqItem.doctor_fingerprint || '').toLowerCase();
      if (displayedFingerprint && localFingerprint !== displayedFingerprint) {
        throw new Error('Doctor public key fingerprint changed since this request was displayed. Refresh and re-verify the fingerprint before approving.');
      }
      if ((doctorKeyData.public_key_fingerprint || '').toLowerCase() !== localFingerprint) {
        throw new Error('Doctor public key does not match its declared fingerprint. Approval aborted.');
      }

      const wrappedKeyB64 = await wrapAesKeyWithSpki(rawBytes, doctorKeyData.public_key);

      const chosenDuration = selectedExpiryMap[reqId] || '60m';
      const expiresAtIso = calculateExpiryIso(chosenDuration);

      await apiClient.post('/access/approve', {
        record_id: reqItem.record_id,
        doctor_id: reqItem.doctor_id,
        wrapped_key: wrappedKeyB64,
        expires_at: expiresAtIso,
        request_id: reqId,
        expected_fingerprint: localFingerprint
      });

      showToast(`Access approved for ${formatDoctorName(reqItem.doctor_name || 'Doctor')} (auto-disables after ${chosenDuration}).`, 'success');
      await fetchAccessRequests();
      await fetchAccessActivity();
      await fetchRecords();
    } catch (err) {
      showToast(err.response?.data?.detail || err.message || 'Approval failed', 'error');
    } finally {
      setApprovingRequestId(null);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!confirmRevokeModal) return;
    const { recordId, doctorId, accessType } = confirmRevokeModal;
    setRevoking(true);
    try {
      await apiClient.post('/access/revoke', {
        record_id: recordId,
        doctor_id: doctorId,
        ...(accessType ? { access_type: accessType } : {})
      });
      showToast('Access grant revoked immediately.', 'success');
      setConfirmRevokeModal(null);
      await fetchAccessRequests();
      await fetchAccessActivity();
      await fetchRecords();
    } catch (err) {
      showToast(err.response?.data?.detail || err.message || 'Revocation failed', 'error');
    } finally {
      setRevoking(false);
    }
  };

  const pendingRequests = accessRequests.filter((r) => r.status === 'pending');

  const allActiveGrants = useMemo(() => {
    if (accessActivity.grants && accessActivity.grants.length > 0) {
      return accessActivity.grants;
    }
    const reqByKey = {};
    accessRequests.forEach((req) => {
      if (req.record_id && req.doctor_id && req.doctor_name) {
        reqByKey[`${req.record_id}:${req.doctor_id}`] = req;
      }
    });
    const fallbackList = [];
    records.forEach((rec) => {
      const recId = rec.id || rec.record_id;
      (rec.key_envelopes || []).forEach((env) => {
        const reqMeta = reqByKey[`${recId}:${env.recipient_user_id}`];
        fallbackList.push({
          grant_id: `std:${recId}:${env.recipient_user_id}`,
          record_id: recId,
          record_filename: rec.filename,
          doctor_id: env.recipient_user_id,
          doctor_name: env.recipient_name || reqMeta?.doctor_name || 'Doctor',
          doctor_email: env.recipient_email || '',
          specialization: env.recipient_specialization || reqMeta?.specialization,
          hospital_affiliation: env.recipient_hospital || reqMeta?.hospital_affiliation,
          doctor_fingerprint: env.recipient_key_fingerprint,
          access_type: 'standard',
          status: env.effective_status || env.status,
          expires_at: env.expires_at,
          expires_at_epoch: env.expires_at_epoch,
          granted_at: env.created_at,
          access_count: env.access_count || 0,
          last_accessed_at: env.last_accessed_at,
          blockchain_tx_hash: env.blockchain_tx_hash
        });
      });
    });
    return fallbackList;
  }, [accessActivity.grants, accessRequests, records]);

  const isGrantActiveNow = (grant) => {
    if (!grant || grant.status !== 'active') return false;
    const expMs = parseExpiresAtMs(grant.expires_at_epoch ?? grant.expires_at);
    return expMs === null || nowMs < expMs;
  };

  const filteredGrants = accessFilterRecordId
    ? allActiveGrants.filter((g) => g.record_id === accessFilterRecordId)
    : allActiveGrants;

  const filteredAccessLogs = accessFilterRecordId
    ? (accessActivity.access_logs || []).filter((l) => l.record_id === accessFilterRecordId)
    : (accessActivity.access_logs || []);

  const bentoCards = [
    {
      label: 'Total Encrypted Records',
      value: records.length,
      sublabel: 'Client-side AES-256-GCM',
      icon: Lock,
      tone: 'teal'
    },
    {
      label: 'Active Doctor Shares',
      value: allActiveGrants.filter((g) => isGrantActiveNow(g)).length,
      sublabel: '60-min auto-expiring grants',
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
      value: `${vaultKeyCount} ${vaultKeyCount === 1 ? 'Key' : 'Keys'}`,
      sublabel: 'IndexedDB medchain_vault',
      icon: KeyRound,
      tone: 'success',
      action: {
        text: 'Backup Vault',
        onClick: () => setShowBackupModal(true)
      }
    }
  ];

  const tabs = [
    { id: 'records', label: 'Records Repository', icon: FileText },
    {
      id: 'access',
      label: `Access & Doctor Activity${pendingRequests.length > 0 ? ` (${pendingRequests.length})` : ''}`,
      icon: UserCheck
    },
    { id: 'cryptolab', label: 'Crypto & Audit Lab', icon: Cpu },
    { id: 'vault', label: 'Key Vault & Backup', icon: KeyRound }
  ];

  return (
    <div className="dashboard-stack">
      {showKeyWarning && (
        <div className="key-warning-banner" role="region" aria-label="Key custody notice">
          <div className="key-warning-content">
            <AlertTriangle size={18} color="var(--warning)" style={{ flexShrink: 0 }} aria-hidden="true" />
            <span>
              <strong>Key Custody Notice:</strong> Your encryption keys are stored only in this browser. Export an encrypted backup or clearing site data will make your records unreadable.
            </span>
          </div>

          <div className="key-warning-actions">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              style={{ borderColor: 'rgba(217, 119, 6, 0.4)' }}
              onClick={() => setShowBackupModal(true)}
            >
              Export Vault Backup
            </button>
            <button
              type="button"
              className="btn-icon"
              onClick={dismissWarning}
              title="Dismiss notice for this session"
              aria-label="Dismiss key custody notice"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      <BentoMetrics cards={bentoCards} loading={loadingRecords && records.length === 0} />

      <TabNav tabs={tabs} activeTab={activeTab} onChange={setActiveTab} />

      {activeTab === 'records' && (
        <div className="dashboard-stack">
          <RecordUpload
            onUploadSuccess={handleUploadSuccess}
            onError={(msg) => showToast(msg, 'error')}
          />

          <RecordList
            records={records}
            nowMs={nowMs}
            onRefresh={() => {
              fetchRecords();
              fetchAccessActivity();
            }}
            onOpenBackup={() => setShowBackupModal(true)}
            onInspectRecord={(rec) => setInspectRecord(rec)}
            onShareRecord={(rec) => setSharingRecord(rec)}
            onViewDoctorAccess={(rec) => {
              setAccessFilterRecordId(rec.id || rec.record_id || '');
              setActiveTab('access');
            }}
          />
        </div>
      )}

      {activeTab === 'access' && (
        <div className="dashboard-stack">
          {accessFilterRecordId && (
            <div className="detail-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
              <div style={{ fontSize: '0.875rem', color: 'var(--text)' }}>
                Filtering doctor access &amp; activity for record{' '}
                <code className="mono-code">{accessFilterRecordId.slice(0, 8)}...</code>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setAccessFilterRecordId('')}
              >
                <X size={14} aria-hidden="true" />
                <span>Show All Documents</span>
              </button>
            </div>
          )}

          <div>
            <div className="section-header-row">
              <div>
                <h2 className="section-heading">Pending Doctor Access Requests</h2>
                <p style={{ margin: '2px 0 0 0', fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  Approved access automatically expires and disables the document after at most 60 minutes.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  fetchAccessRequests();
                  fetchAccessActivity();
                }}
                className="btn btn-secondary btn-sm"
              >
                <RefreshCw size={14} className={loadingRequests || loadingActivity ? 'spin' : ''} aria-hidden="true" />
                <span>Refresh Activity</span>
              </button>
            </div>

            {loadingRequests ? (
              <div className="card">
                <SkeletonTable rows={3} />
              </div>
            ) : pendingRequests.length === 0 ? (
              <div className="card">
                <EmptyState
                  icon={UserCheck}
                  iconTone="primary"
                  title="No pending access requests"
                  description="Share your Record ID or QR code with your doctor to receive access requests."
                />
              </div>
            ) : (
              <div className="requests-cards-grid">
                {pendingRequests.map((req) => {
                  const reqId = req.request_id;
                  const isApproving = approvingRequestId === reqId;
                  const selectedDuration = selectedExpiryMap[reqId] || '60m';

                  return (
                    <div key={reqId} className="card card-compact dashboard-stack" style={{ gap: '14px', marginBottom: 0 }}>
                      <div className="workspace-header">
                        <div>
                          <div style={{ fontWeight: 600, fontSize: '1rem', color: 'var(--text)' }}>
                            {formatDoctorName(req.doctor_name || 'Specialist')}
                          </div>
                          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                            {req.specialization || 'Clinical Doctor'} · {req.hospital_affiliation || 'Affiliated Clinic'}
                          </div>
                        </div>
                        <span className="badge badge-warning">
                          <Clock size={12} aria-hidden="true" />
                          <span>Pending Approval</span>
                        </span>
                      </div>

                      <div className="detail-tile" style={{ gap: '6px' }}>
                        <div style={{ fontSize: '0.8125rem' }}>
                          <strong>Target Record:</strong> {req.record_filename || 'Record'}
                        </div>
                        <div style={{ fontSize: '0.8125rem' }}>
                          <strong>Reason:</strong> {req.reason || 'Clinical Consultation'}
                        </div>
                        {req.doctor_fingerprint && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '2px', flexWrap: 'wrap' }}>
                            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                              SHA-256 Fingerprint (verify via out-of-band channel):
                            </span>
                            <code className="mono-code">
                              {req.doctor_fingerprint.slice(0, 16)}...
                            </code>
                          </div>
                        )}
                      </div>

                      <div className="workspace-header">
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <label htmlFor={`expiry-${reqId}`} className="form-label" style={{ margin: 0, color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                            Duration:
                          </label>
                          <select
                            id={`expiry-${reqId}`}
                            value={selectedDuration}
                            onChange={(e) => setSelectedExpiryMap({ ...selectedExpiryMap, [reqId]: e.target.value })}
                            className="form-input"
                            style={{ padding: '4px 10px', fontSize: '0.75rem', width: 'auto' }}
                          >
                            <option value="15m">15 Minutes</option>
                            <option value="30m">30 Minutes</option>
                            <option value="60m">60 Minutes (Max · Auto-Disable)</option>
                          </select>
                        </div>

                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => handleApproveAccess(req)}
                          disabled={isApproving}
                        >
                          <ShieldCheck size={14} aria-hidden="true" />
                          <span>{isApproving ? 'Wrapping Key...' : 'Approve Access'}</span>
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div>
            <h2 className="section-heading" style={{ marginBottom: '14px' }}>
              Active &amp; Past Doctor Access Grants (60-Min Auto-Disable)
            </h2>

            {loadingActivity && filteredGrants.length === 0 ? (
              <div className="card">
                <SkeletonTable rows={3} />
              </div>
            ) : filteredGrants.length === 0 ? (
              <div className="card">
                <EmptyState
                  icon={Shield}
                  iconTone="neutral"
                  title="No active or past grants"
                  description="No standard or emergency doctor grants have been created for your records yet."
                />
              </div>
            ) : (
              <div className="card card-flush">
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Document</th>
                        <th scope="col">Doctor</th>
                        <th scope="col">Mode</th>
                        <th scope="col">Status</th>
                        <th scope="col">Document Views</th>
                        <th scope="col">Expires At</th>
                        <th scope="col" style={{ textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredGrants.map((grant) => {
                        const expTarget = grant.expires_at_epoch ?? grant.expires_at;
                        const expMs = parseExpiresAtMs(expTarget);
                        const isRevoked = grant.status === 'revoked';
                        const isExpired = !isRevoked && (grant.status === 'expired' || (expMs !== null && nowMs >= expMs));
                        const isActive = grant.status === 'active' && !isExpired;
                        const countdown = isActive ? formatRemainingCountdown(expTarget, nowMs) : null;

                        return (
                          <tr key={grant.grant_id || `${grant.record_id}:${grant.doctor_id}:${grant.access_type}`}>
                            <td>
                              <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                                {grant.record_filename || 'Record'}
                              </div>
                              <code style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                                {grant.record_id.slice(0, 8)}...
                              </code>
                            </td>
                            <td>
                              <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                                {formatDoctorName(grant.doctor_name || 'Doctor')}
                              </div>
                              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                {grant.specialization || 'Clinician'}{grant.hospital_affiliation ? ` · ${grant.hospital_affiliation}` : ''}
                              </div>
                              {grant.doctor_email && (
                                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                                  {grant.doctor_email}
                                </div>
                              )}
                              {grant.doctor_fingerprint && (
                                <code className="mono-code" style={{ marginTop: '3px', display: 'inline-block' }}>
                                  {grant.doctor_fingerprint.slice(0, 12)}...
                                </code>
                              )}
                            </td>
                            <td>
                              {grant.access_type === 'emergency' ? (
                                <span className="badge badge-danger">
                                  <Siren size={12} aria-hidden="true" />
                                  <span>Emergency ZKP</span>
                                </span>
                              ) : (
                                <span className="badge badge-primary">
                                  <ShieldCheck size={12} aria-hidden="true" />
                                  <span>Standard</span>
                                </span>
                              )}
                            </td>
                            <td>
                              {isActive && (
                                <span className="badge badge-success tabular-nums">
                                  <Clock size={12} aria-hidden="true" />
                                  <span>{countdown ? `Active · ${countdown} left` : 'Active'}</span>
                                </span>
                              )}
                              {isRevoked && <span className="badge badge-danger">Revoked</span>}
                              {isExpired && !isRevoked && <span className="badge badge-warning">Disabled (Expired)</span>}
                            </td>
                            <td style={{ fontSize: '0.8125rem', color: 'var(--text)' }}>
                              <div style={{ fontWeight: 600 }}>
                                {grant.access_count > 0 ? `${grant.access_count} ${grant.access_count === 1 ? 'access' : 'accesses'}` : 'Not opened yet'}
                              </div>
                              {grant.last_accessed_at && (
                                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                                  Last: {new Date(grant.last_accessed_at).toLocaleString()}
                                </div>
                              )}
                            </td>
                            <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                              {expMs !== null ? new Date(expMs).toLocaleString() : 'N/A'}
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              {isActive && (
                                <button
                                  type="button"
                                  className="btn btn-danger-outline btn-sm"
                                  onClick={() =>
                                    setConfirmRevokeModal({
                                      recordId: grant.record_id,
                                      doctorId: grant.doctor_id,
                                      accessType: grant.access_type,
                                      doctorName: formatDoctorName(grant.doctor_name || 'Doctor'),
                                      recordName: grant.record_filename
                                    })
                                  }
                                >
                                  <Ban size={12} aria-hidden="true" />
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

          <div>
            <h2 className="section-heading" style={{ marginBottom: '14px' }}>
              Document Access Log (Which Doctor Accessed Which Document)
            </h2>

            {loadingActivity && filteredAccessLogs.length === 0 ? (
              <div className="card">
                <SkeletonTable rows={3} />
              </div>
            ) : filteredAccessLogs.length === 0 ? (
              <div className="card">
                <EmptyState
                  icon={Eye}
                  iconTone="teal"
                  title="No doctor document accesses recorded yet"
                  description="Whenever an authorized or emergency doctor decrypts a document or runs AI analysis on it, the event appears here with the doctor identity and timestamp."
                />
              </div>
            ) : (
              <div className="card card-flush">
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Document Accessed</th>
                        <th scope="col">Accessed By (Doctor)</th>
                        <th scope="col">Action</th>
                        <th scope="col">Access Mode</th>
                        <th scope="col">Accessed At</th>
                        <th scope="col">Current Access</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAccessLogs.map((logItem) => {
                        const expMs = parseExpiresAtMs(logItem.expires_at);
                        const isRevoked = logItem.grant_status === 'revoked';
                        const isExpired = !isRevoked && (logItem.grant_status === 'expired' || (expMs !== null && nowMs >= expMs));
                        const isActive = logItem.grant_status === 'active' && !isExpired;
                        const countdown = isActive ? formatRemainingCountdown(logItem.expires_at, nowMs) : null;

                        return (
                          <tr key={logItem.log_id}>
                            <td>
                              <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                                {logItem.record_filename || 'Clinical Record'}
                              </div>
                              <code style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                                {logItem.record_id.slice(0, 8)}...
                              </code>
                            </td>
                            <td>
                              <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                                {formatDoctorName(logItem.doctor_name || 'Doctor')}
                              </div>
                              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                {logItem.specialization || 'Clinician'}{logItem.hospital_affiliation ? ` · ${logItem.hospital_affiliation}` : ''}
                              </div>
                              {logItem.doctor_email && (
                                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                                  {logItem.doctor_email}
                                </div>
                              )}
                            </td>
                            <td style={{ fontSize: '0.8125rem', fontWeight: 500, color: 'var(--text)' }}>
                              {formatOperationLabel(logItem.operation)}
                            </td>
                            <td>
                              {logItem.access_type === 'emergency' ? (
                                <span className="badge badge-danger">Emergency ZKP</span>
                              ) : (
                                <span className="badge badge-primary">Standard Grant</span>
                              )}
                            </td>
                            <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                              {logItem.accessed_at ? new Date(logItem.accessed_at).toLocaleString() : 'N/A'}
                            </td>
                            <td>
                              {isActive && (
                                <span className="badge badge-success tabular-nums">
                                  {countdown ? `Active · ${countdown} left` : 'Active'}
                                </span>
                              )}
                              {isRevoked && <span className="badge badge-danger">Revoked</span>}
                              {isExpired && !isRevoked && <span className="badge badge-warning">Disabled (Expired)</span>}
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

      {activeTab === 'cryptolab' && <CryptoLabPanel />}

      {activeTab === 'vault' && (
        <div className="card">
          <div className="card-header">
            <div className="card-title">
              <KeyRound size={20} color="var(--primary)" aria-hidden="true" />
              <span>Browser IndexedDB Key Vault (medchain_vault)</span>
            </div>

            <div className="action-row">
              <button type="button" className="btn btn-secondary" onClick={() => setShowBackupModal(true)}>
                <Upload size={16} aria-hidden="true" />
                <span>Restore Vault</span>
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setShowBackupModal(true)}>
                <Download size={16} aria-hidden="true" />
                <span>Export Vault Backup</span>
              </button>
              {vaultKeys.length > 0 && (
                <button
                  type="button"
                  className="btn btn-danger-outline"
                  onClick={handleClearVault}
                >
                  <Trash2 size={16} aria-hidden="true" />
                  <span>Clear Vault</span>
                </button>
              )}
            </div>
          </div>

          <p style={{ color: 'var(--text-muted)', fontSize: '0.875rem', lineHeight: 1.5, margin: '0 0 20px 0' }}>
            MedChain generates symmetric AES-256-GCM encryption keys client-side inside this browser&apos;s IndexedDB. Raw keys are never transmitted to the backend server. Use the encrypted backup option to create an off-line, passphrase-protected <code className="mono-code">.medchain-vault.json</code> backup.
          </p>

          <div className="detail-tile" style={{ marginBottom: '20px' }}>
            <div className="workspace-header">
              <div>
                <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                  Active Stored Keys: {vaultKeys.length}
                </div>
                <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  Keys bound to local patient health records
                </div>
              </div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={refreshVaultStatus}>
                <RefreshCw size={14} aria-hidden="true" />
                <span>Refresh Status</span>
              </button>
            </div>
          </div>

          {vaultKeys.length === 0 ? (
            <EmptyState
              icon={KeyRound}
              iconTone="teal"
              title="No keys stored in local vault yet"
              description="Upload an encrypted record to populate your browser key store."
            />
          ) : (
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Record ID</th>
                    <th scope="col">Storage Store</th>
                    <th scope="col">Key Algorithm</th>
                    <th scope="col">Key Type</th>
                    <th scope="col">Created At</th>
                    <th scope="col" style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {vaultKeys.map((vk) => (
                    <tr key={vk.record_id}>
                      <td>
                        <code className="mono-code">{vk.record_id}</code>
                      </td>
                      <td style={{ fontSize: '0.8125rem' }}>IndexedDB / record_keys</td>
                      <td style={{ fontSize: '0.8125rem' }}>AES-GCM-256</td>
                      <td style={{ fontSize: '0.8125rem' }}>Extractable CryptoKey</td>
                      <td style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                        {vk.created_at ? new Date(vk.created_at).toLocaleString() : 'N/A'}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="btn-icon-danger"
                          onClick={() => handleRemoveSingleKey(vk.record_id)}
                          title="Delete key from local vault"
                          aria-label={`Delete key for record ${vk.record_id}`}
                        >
                          <Trash2 size={15} aria-hidden="true" />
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

      <Modal
        isOpen={Boolean(confirmRevokeModal)}
        onClose={() => setConfirmRevokeModal(null)}
        title="Revoke Doctor Access?"
        titleId="revoke-modal-title"
        icon={Ban}
        iconTone="danger"
        headerVariant="danger"
        maxWidth="480px"
        closeDisabled={revoking}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setConfirmRevokeModal(null)} disabled={revoking}>
              Cancel
            </button>
            <button type="button" className="btn btn-danger" onClick={handleConfirmRevoke} disabled={revoking}>
              {revoking ? 'Revoking...' : 'Confirm Revocation'}
            </button>
          </>
        }
      >
        <div style={{ fontSize: '0.875rem', color: 'var(--text)', lineHeight: 1.5 }}>
          <p style={{ margin: '0 0 12px 0' }}>
            You are revoking <strong>{confirmRevokeModal?.doctorName || 'this doctor'}</strong>&apos;s access to record{' '}
            <strong>{confirmRevokeModal?.recordName || 'Clinical Record'}</strong>.
          </p>
          <p style={{ margin: 0, color: 'var(--danger-text)', fontWeight: 500 }}>
            The doctor will lose access immediately. Data they already opened cannot be recalled.
          </p>
        </div>
      </Modal>

      <ShareRecordModal
        isOpen={Boolean(sharingRecord)}
        onClose={() => setSharingRecord(null)}
        record={sharingRecord}
      />

      <VaultBackupModal
        isOpen={showBackupModal}
        onClose={() => setShowBackupModal(false)}
        onVaultUpdated={refreshVaultStatus}
        ownerId={user?.id ?? null}
        ownedRecordIds={ownedRecordIds}
      />

      <RecordInspectorDrawer
        record={inspectRecord}
        isOpen={Boolean(inspectRecord)}
        onClose={() => setInspectRecord(null)}
      />

      <ConfirmModal
        isOpen={Boolean(vaultConfirmAction)}
        onClose={() => setVaultConfirmAction(null)}
        onConfirm={executeVaultConfirm}
        title={vaultConfirmAction?.type === 'clear' ? 'Clear Browser Key Vault' : 'Remove Record Key'}
        message={
          vaultConfirmAction?.type === 'clear'
            ? 'Are you sure you want to clear your local Browser Key Vault? This deletes all AES keys stored in IndexedDB. Make sure you have exported a vault backup first.'
            : `Permanently remove key for record ${vaultConfirmAction?.recordId?.slice(0, 8) || ''}... from browser vault?`
        }
        confirmLabel={vaultConfirmAction?.type === 'clear' ? 'Clear Key Vault' : 'Remove Key'}
        variant="danger"
        busy={vaultBusy}
      />
    </div>
  );
}
