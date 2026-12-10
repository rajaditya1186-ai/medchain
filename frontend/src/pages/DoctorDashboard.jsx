import React, { useState, useEffect, useRef } from 'react';
import {
  KeyRound,
  ShieldCheck,
  Lock,
  Clock,
  FileText,
  Download,
  Send,
  RefreshCw,
  AlertTriangle,
  Sparkles,
  ExternalLink,
  Activity,
  Siren,
  Heart,
  Phone,
  X,
  Image as ImageIcon
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { apiClient } from '../api/client';
import { formatDoctorName, formatBytes, formatRemainingCountdown, parseExpiresAtMs } from '../utils/formatters';
import {
  generateAndStoreDoctorKeys,
  getDoctorPrivateKey,
  getDoctorPublicKeyInfo,
  unwrapRecordKey
} from '../utils/keyVault';
import { decryptAuthorizedRecordPackage } from '../utils/crypto';
import VitalsTrendChart from '../components/VitalsTrendChart';
import BreakGlassModal from '../components/BreakGlassModal';
import BentoMetrics from '../components/BentoMetrics';
import { TabNav, EmptyState, SkeletonTable, AlertBanner, Modal } from '../components/ui';
import { getEtaPrivateKey, storeEtaPrivateKeyPem } from '../utils/etaKey';
import { preloadZkpArtifacts } from '../utils/snarkjsLoader';

export default function DoctorDashboard() {
  const { user, updateProfileState } = useAuth();
  const { showToast } = useToast();
  const [activeTab, setActiveTab] = useState('records');

  const [hasRegisteredKey, setHasRegisteredKey] = useState(false);
  const [keyFingerprint, setKeyFingerprint] = useState('');
  const [generatingKey, setGeneratingKey] = useState(false);
  const [showReplaceModal, setShowReplaceModal] = useState(false);

  const [authorizedRecords, setAuthorizedRecords] = useState([]);
  const [loadingRecords, setLoadingRecords] = useState(false);

  const [requestRecordId, setRequestRecordId] = useState('');
  const [requestReason, setRequestReason] = useState('Clinical Consultation');
  const [submittingRequest, setSubmittingRequest] = useState(false);
  const [outgoingRequests, setOutgoingRequests] = useState([]);
  const [loadingRequests, setLoadingRequests] = useState(false);

  const [inspectRecord, setInspectRecord] = useState(null);
  const [decryptingRecordId, setDecryptingRecordId] = useState(null);
  const [decryptedFileUrl, setDecryptedFileUrl] = useState(null);
  const [decryptedFilename, setDecryptedFilename] = useState('');
  const [decryptedMime, setDecryptedMime] = useState('');
  const [emergencyPatientContext, setEmergencyPatientContext] = useState(null);

  useEffect(() => {
    preloadZkpArtifacts().catch(() => {});
  }, []);

  useEffect(() => {
    return () => {
      if (decryptedFileUrl) {
        URL.revokeObjectURL(decryptedFileUrl);
      }
    };
  }, [decryptedFileUrl]);

  const handleImportEtaKey = async (event) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) {
      return;
    }
    try {
      const pemText = await file.text();
      if (!storeEtaPrivateKeyPem(pemText)) {
        throw new Error('File is not a PKCS#8 private key PEM.');
      }
      showToast('Emergency Triage (ETA) private key imported into session key store.', 'success');
    } catch (err) {
      showToast(err.message || 'Invalid ETA PKCS#8 private key PEM file.', 'error');
    }
  };

  const [aiSelectedRecord, setAiSelectedRecord] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiSummary, setAiSummary] = useState(null);
  const [aiAnomalies, setAiAnomalies] = useState(null);
  const [aiError, setAiError] = useState(null);
  const [aiBatchResults, setAiBatchResults] = useState([]);
  const [aiBatchProgress, setAiBatchProgress] = useState(null);
  const [showBreakGlassModal, setShowBreakGlassModal] = useState(false);
  const [breakGlassRecordId, setBreakGlassRecordId] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const aiRunIdRef = useRef(0);

  const checkLocalAndServerKeys = async () => {
    try {
      const localKeyInfo = await getDoctorPublicKeyInfo(user?.id ?? null, user?.public_key_fingerprint ?? null);
      if (localKeyInfo?.fingerprint) {
        setKeyFingerprint(localKeyInfo.fingerprint);
        setHasRegisteredKey(true);
      } else if (user?.public_key_fingerprint) {
        setKeyFingerprint(user.public_key_fingerprint);
        setHasRegisteredKey(true);
      } else {
        setKeyFingerprint(null);
        setHasRegisteredKey(false);
      }
    } catch (err) {
      setHasRegisteredKey(false);
    }
  };

  const fetchRecords = async () => {
    setLoadingRecords(true);
    try {
      const data = await apiClient.get('/records');
      setAuthorizedRecords(Array.isArray(data) ? data : []);
    } catch (err) {
      showToast(err.response?.data?.detail || 'Failed to load authorized records', 'error');
    } finally {
      setLoadingRecords(false);
    }
  };

  const fetchRequests = async () => {
    setLoadingRequests(true);
    try {
      const data = await apiClient.get('/access/requests');
      setOutgoingRequests(Array.isArray(data) ? data : []);
    } catch (err) {
      showToast(err.response?.data?.detail || 'Failed to load access requests', 'error');
    } finally {
      setLoadingRequests(false);
    }
  };

  useEffect(() => {
    checkLocalAndServerKeys();
    fetchRecords();
    fetchRequests();
  }, [user]);

  useEffect(() => {
    if (authorizedRecords.length === 0 && !inspectRecord && !aiSelectedRecord && aiBatchResults.length === 0) {
      return undefined;
    }
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(timer);
  }, [authorizedRecords.length, inspectRecord, aiSelectedRecord, aiBatchResults.length]);

  useEffect(() => {
    const expiredRecords = authorizedRecords.filter((rec) => {
      const expMs = parseExpiresAtMs(rec.grant_expires_at);
      return expMs !== null && expMs <= nowMs;
    });
    if (expiredRecords.length === 0) {
      return;
    }
    const expiredIds = new Set(expiredRecords.map((rec) => rec.record_id || rec.id));
    setAuthorizedRecords((prev) => prev.filter((rec) => !expiredIds.has(rec.record_id || rec.id)));
    if (inspectRecord && expiredIds.has(inspectRecord.record_id || inspectRecord.id)) {
      if (decryptedFileUrl) {
        URL.revokeObjectURL(decryptedFileUrl);
      }
      setDecryptedFileUrl(null);
      setDecryptedFilename('');
      setDecryptedMime('');
      setInspectRecord(null);
    }
    if (aiSelectedRecord && expiredIds.has(aiSelectedRecord.record_id || aiSelectedRecord.id)) {
      setAiSelectedRecord(null);
      setAiSummary(null);
      setAiAnomalies(null);
      setAiError(null);
    }
    if (aiBatchResults.length > 0) {
      setAiBatchResults((prev) => prev.filter((item) => !expiredIds.has(item.record?.record_id || item.record?.id)));
    }
    showToast('Access window expired; document access has been disabled.', 'warning');
  }, [nowMs, authorizedRecords, inspectRecord, aiSelectedRecord, aiBatchResults.length, decryptedFileUrl, showToast]);

  const handleGenerateAndRegisterKey = async () => {
    setGeneratingKey(true);
    try {
      const keyInfo = await generateAndStoreDoctorKeys(user?.id ?? null, (spkiBase64) =>
        apiClient.post('/users/me/public-key', { public_key: spkiBase64 })
      );
      const res = keyInfo.registration || {};
      const registeredFingerprint = res.public_key_fingerprint || keyInfo.fingerprint;

      updateProfileState({ public_key: keyInfo.spkiBase64, public_key_fingerprint: registeredFingerprint });
      setKeyFingerprint(registeredFingerprint);
      setHasRegisteredKey(true);
      setShowReplaceModal(false);
      showToast('RSA-OAEP-2048 keypair generated and public key registered.', 'success');
    } catch (err) {
      showToast(err.response?.data?.detail || err.message || 'Key registration failed', 'error');
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleSendAccessRequest = async (e) => {
    e.preventDefault();
    if (!requestRecordId.trim()) {
      showToast('Please enter a valid Record ID', 'error');
      return;
    }

    setSubmittingRequest(true);
    try {
      await apiClient.post('/access/request', {
        record_id: requestRecordId.trim(),
        reason: requestReason.trim()
      });
      showToast('Access request submitted successfully.', 'success');
      setRequestRecordId('');
      await fetchRequests();
    } catch (err) {
      showToast(err.response?.data?.detail || err.message || 'Failed to submit access request', 'error');
    } finally {
      setSubmittingRequest(false);
    }
  };

  const handleDecryptAndOpen = async (record) => {
    setDecryptingRecordId(record.id || record.record_id);
    if (decryptedFileUrl) {
      URL.revokeObjectURL(decryptedFileUrl);
    }
    setDecryptedFileUrl(null);

    try {
      const recId = record.record_id || record.id;
      const { plaintextBytes } = await decryptAuthorizedRecordPackage(recId, {
        apiClient,
        getDoctorPrivateKey: () => getDoctorPrivateKey(user?.id ?? null, user?.public_key_fingerprint ?? null),
        getEtaPrivateKey,
        unwrapRecordKey
      });

      let mimeType = record.file_type;
      if (!mimeType || mimeType === 'application/octet-stream') {
        const fname = (record.filename || '').toLowerCase();
        if (fname.endsWith('.pdf')) mimeType = 'application/pdf';
        else if (fname.endsWith('.png')) mimeType = 'image/png';
        else if (fname.endsWith('.jpg') || fname.endsWith('.jpeg')) mimeType = 'image/jpeg';
        else mimeType = 'application/pdf';
      }
      const blob = new Blob([plaintextBytes], { type: mimeType });
      const blobUrl = URL.createObjectURL(blob);
      let downloadName = record.filename || `record-${recId.slice(0, 8)}.pdf`;
      if (!downloadName.includes('.')) {
        downloadName += mimeType.includes('png') ? '.png' : mimeType.includes('jpeg') ? '.jpg' : '.pdf';
      }

      setDecryptedFileUrl(blobUrl);
      setDecryptedFilename(downloadName);
      setDecryptedMime(mimeType);
      setInspectRecord(record);
      showToast('Record decrypted locally in memory.', 'success');
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Decryption failed';
      showToast(msg, 'error');
    } finally {
      setDecryptingRecordId(null);
    }
  };

  const handleRunAiInsights = async (record) => {
    const recId = record.record_id || record.id;
    const runId = ++aiRunIdRef.current;
    const isCurrentRun = () => runId === aiRunIdRef.current;
    setAiSelectedRecord(record);
    setAiBatchResults([]);
    setAiBatchProgress(null);
    setActiveTab('ai');
    setAiLoading(true);
    setAiError(null);
    setAiSummary(null);
    setAiAnomalies(null);

    try {
      const { plaintextBytes } = await decryptAuthorizedRecordPackage(recId, {
        apiClient,
        getDoctorPrivateKey: () => getDoctorPrivateKey(user?.id ?? null, user?.public_key_fingerprint ?? null),
        getEtaPrivateKey,
        unwrapRecordKey
      });

      const mimeType = record.file_type || 'application/pdf';
      const blob = new Blob([plaintextBytes], { type: mimeType });
      const filename = record.filename || 'report.pdf';

      const formData = new FormData();
      formData.append('record_id', recId);
      formData.append('file', blob, filename);
      formData.append('force_fallback', 'false');

      const summaryResponse = await apiClient.post('/ai/summarize', formData);
      if (!isCurrentRun()) return;
      setAiSummary(summaryResponse);

      const visitsToAnalyze =
        summaryResponse?.visits && summaryResponse.visits.length > 0 ? summaryResponse.visits : [];

      if (visitsToAnalyze.length > 0) {
        const anomaliesResponse = await apiClient.post('/ai/anomalies', {
          record_id: recId,
          visits: visitsToAnalyze
        });
        if (!isCurrentRun()) return;
        setAiAnomalies({ ...anomaliesResponse, visits: visitsToAnalyze });
      } else {
        setAiAnomalies(null);
      }

      showToast('AI analysis completed successfully.', 'success');
    } catch (err) {
      if (!isCurrentRun()) return;
      const msg = err.response?.data?.detail || err.message || 'AI processing failed';
      setAiError(msg);
      showToast(msg, 'error');
    } finally {
      if (isCurrentRun()) setAiLoading(false);
    }
  };

  const handleScanAllRecordsAi = async (recordsOverride = null) => {
    const targetList = Array.isArray(recordsOverride) && recordsOverride.length > 0
      ? recordsOverride
      : activeAuthorizedRecords;
    if (targetList.length === 0) {
      showToast('No active authorized documents available to scan.', 'info');
      return;
    }

    const runId = ++aiRunIdRef.current;
    const isCurrentRun = () => runId === aiRunIdRef.current;
    setAiSelectedRecord(null);
    setAiSummary(null);
    setAiAnomalies(null);
    setAiError(null);
    setAiBatchResults([]);
    setAiBatchProgress({ done: 0, total: targetList.length });
    setActiveTab('ai');
    setAiLoading(true);

    const collectedResults = [];
    const collectedVisits = [];
    let primaryRecordIdForAnomalies = null;

    try {
      for (let idx = 0; idx < targetList.length; idx++) {
        if (!isCurrentRun()) return;
        const rec = targetList[idx];
        const recId = rec.record_id || rec.id;
        try {
          const { plaintextBytes } = await decryptAuthorizedRecordPackage(recId, {
            apiClient,
            getDoctorPrivateKey: () => getDoctorPrivateKey(user?.id ?? null, user?.public_key_fingerprint ?? null),
            getEtaPrivateKey,
            unwrapRecordKey
          });
          const mimeType = rec.file_type || 'application/pdf';
          const blob = new Blob([plaintextBytes], { type: mimeType });
          const filename = rec.filename || 'report.pdf';
          const formData = new FormData();
          formData.append('record_id', recId);
          formData.append('file', blob, filename);
          formData.append('force_fallback', 'false');

          const summaryResponse = await apiClient.post('/ai/summarize', formData);
          if (!isCurrentRun()) return;
          if (!primaryRecordIdForAnomalies) {
            primaryRecordIdForAnomalies = recId;
          }
          if (Array.isArray(summaryResponse?.visits)) {
            summaryResponse.visits.forEach((v) => {
              if (v && v.date && v.metrics) {
                collectedVisits.push(v);
              }
            });
          }
          collectedResults.push({ record: rec, summary: summaryResponse, error: null });
        } catch (recErr) {
          const recMsg = recErr.response?.data?.detail || recErr.message || 'AI scan failed for record';
          collectedResults.push({ record: rec, summary: null, error: recMsg });
        }
        if (!isCurrentRun()) return;
        setAiBatchResults([...collectedResults]);
        setAiBatchProgress({ done: idx + 1, total: targetList.length });
      }

      if (primaryRecordIdForAnomalies && collectedVisits.length > 0) {
        const sortedVisits = [...collectedVisits].sort((a, b) => String(a.date).localeCompare(String(b.date)));
        const anomaliesResponse = await apiClient.post('/ai/anomalies', {
          record_id: primaryRecordIdForAnomalies,
          visits: sortedVisits
        });
        if (!isCurrentRun()) return;
        setAiAnomalies({ ...anomaliesResponse, visits: sortedVisits });
      } else {
        setAiAnomalies(null);
      }

      const okCount = collectedResults.filter((item) => Boolean(item.summary)).length;
      if (okCount === 0 && collectedResults.length > 0) {
        const firstErr = collectedResults[0].error || 'Failed to scan patient documents.';
        setAiError(firstErr);
        showToast(firstErr, 'error');
      } else {
        showToast(`AI scanned ${okCount} of ${targetList.length} authorized document(s).`, 'success');
      }
    } finally {
      if (isCurrentRun()) {
        setAiLoading(false);
        setAiBatchProgress(null);
      }
    }
  };

  const handleCloseViewer = () => {
    if (decryptedFileUrl) {
      URL.revokeObjectURL(decryptedFileUrl);
    }
    setDecryptedFileUrl(null);
    setInspectRecord(null);
  };

  const activeAuthorizedRecords = authorizedRecords.filter((rec) => {
    const expMs = parseExpiresAtMs(rec.grant_expires_at);
    return expMs === null || expMs > nowMs;
  });

  const pendingRequestsCount = outgoingRequests.filter((r) => r.status === 'pending').length;

  const bentoCards = [
    {
      label: 'RSA Key Status',
      value: hasRegisteredKey ? 'Registered' : 'Not Registered',
      sublabel: hasRegisteredKey ? (keyFingerprint ? `${keyFingerprint.slice(0, 10)}...` : 'Active') : 'Action required',
      icon: KeyRound,
      tone: hasRegisteredKey ? 'success' : 'warning'
    },
    {
      label: 'Authorized Records',
      value: activeAuthorizedRecords.length,
      sublabel: 'Active 60-min time-boxed grants',
      icon: ShieldCheck,
      tone: 'primary'
    },
    {
      label: 'Pending Requests',
      value: pendingRequestsCount,
      sublabel: 'Awaiting patient approval',
      icon: Clock,
      tone: 'primary'
    },
    {
      label: 'Emergency Access',
      value: 'Merkle ZKP',
      sublabel: 'Full Patient or Single Record',
      icon: AlertTriangle,
      tone: 'danger',
      action: {
        text: 'Break-Glass',
        buttonClass: 'btn btn-danger btn-sm',
        onClick: () => {
          setBreakGlassRecordId('');
          setShowBreakGlassModal(true);
        }
      }
    }
  ];

  const tabs = [
    { id: 'records', label: `Authorized Records (${activeAuthorizedRecords.length})` },
    {
      id: 'requests',
      label: `Access Requests${pendingRequestsCount > 0 ? ` (${pendingRequestsCount})` : ''}`
    },
    { id: 'ai', label: 'AI Insights', icon: Sparkles },
    { id: 'keys', label: 'RSA Key Management' }
  ];

  return (
    <div className="dashboard-stack">
      <div className="workspace-header">
        <div>
          <h1 className="workspace-heading">Clinician Workspace</h1>
          <p className="workspace-subheading">
            Welcome, {formatDoctorName(user?.name)}. Review patient records and access advisory clinical insights.
          </p>
        </div>

        <div className="workspace-actions">
          <span className={hasRegisteredKey ? 'badge badge-success' : 'badge badge-warning'}>
            <KeyRound size={14} aria-hidden="true" />
            <span>{hasRegisteredKey ? 'RSA Key Active' : 'Key Unregistered'}</span>
          </span>
          <button
            type="button"
            onClick={() => {
              setBreakGlassRecordId('');
              setShowBreakGlassModal(true);
            }}
            className="btn btn-danger btn-sm"
          >
            <Siren size={14} aria-hidden="true" />
            <span>Emergency Patient Access</span>
          </button>
          <button
            type="button"
            onClick={() => {
              fetchRecords();
              fetchRequests();
            }}
            className="btn btn-secondary btn-sm"
          >
            <RefreshCw size={14} className={loadingRecords || loadingRequests ? 'spin' : ''} aria-hidden="true" />
            <span>Sync</span>
          </button>
        </div>
      </div>

      <BentoMetrics cards={bentoCards} loading={loadingRecords && activeAuthorizedRecords.length === 0} />

      <TabNav tabs={tabs} activeTab={activeTab} onChange={setActiveTab} />

      {activeTab === 'records' && (
        <div className="dashboard-stack" style={{ gap: '16px' }}>
          {emergencyPatientContext && (
            <AlertBanner
              variant="danger"
              title={`Emergency Full-Patient Triage: ${emergencyPatientContext.patient_name || emergencyPatientContext.patient_email}`}
              action={(
                <div className="action-row">
                  <button
                    type="button"
                    onClick={() => {
                      const grantedSet = new Set(emergencyPatientContext.record_ids || []);
                      const targets = grantedSet.size > 0
                        ? activeAuthorizedRecords.filter((rec) => grantedSet.has(rec.record_id || rec.id))
                        : activeAuthorizedRecords;
                      handleScanAllRecordsAi(targets.length > 0 ? targets : activeAuthorizedRecords);
                    }}
                    disabled={aiLoading || activeAuthorizedRecords.length === 0}
                    className="btn btn-primary btn-sm"
                  >
                    <Sparkles size={14} aria-hidden="true" />
                    <span>Scan All Docs (AI)</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setEmergencyPatientContext(null)}
                    className="btn btn-ghost btn-sm"
                    aria-label="Dismiss emergency triage banner"
                  >
                    <X size={14} aria-hidden="true" />
                  </button>
                </div>
              )}
            >
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', marginTop: '6px', fontSize: 'var(--text-xs)' }}>
                <span><strong>Patient:</strong> {emergencyPatientContext.patient_email}</span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <Heart size={12} aria-hidden="true" />
                  <strong>Blood Group:</strong> {emergencyPatientContext.blood_group || 'Not listed'}
                </span>
                <span><strong>Allergies:</strong> {emergencyPatientContext.known_allergies || 'None recorded'}</span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <Phone size={12} aria-hidden="true" />
                  <strong>Emergency Contact:</strong> {emergencyPatientContext.emergency_contact_name || 'N/A'} {emergencyPatientContext.emergency_contact_phone ? `(${emergencyPatientContext.emergency_contact_phone})` : ''}
                </span>
                <span>
                  <strong>Records Unlocked:</strong> {emergencyPatientContext.records_granted ?? emergencyPatientContext.record_ids?.length ?? 0}
                </span>
              </div>
            </AlertBanner>
          )}
          <div className="section-header-row" style={{ marginBottom: 0 }}>
            <h2 className="section-heading">Records With Active Patient Grants</h2>
            <div className="action-row">
              {activeAuthorizedRecords.length > 0 && (
                <button
                  type="button"
                  onClick={() => handleScanAllRecordsAi()}
                  disabled={aiLoading}
                  className="btn btn-primary btn-sm"
                >
                  <Sparkles size={14} aria-hidden="true" />
                  <span>Scan All Docs ({activeAuthorizedRecords.length})</span>
                </button>
              )}
              <button type="button" onClick={fetchRecords} className="btn btn-secondary btn-sm">
                <RefreshCw size={14} className={loadingRecords ? 'spin' : ''} aria-hidden="true" />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          {loadingRecords ? (
            <div className="card">
              <SkeletonTable rows={3} />
            </div>
          ) : activeAuthorizedRecords.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={FileText}
                iconTone="neutral"
                title="No Authorized Records Yet"
                description="Ask patients for their Record ID or scan their Share QR code to submit an access request. Approved records stay active for up to 60 minutes before auto-disabling."
                action={
                  <button type="button" className="btn btn-primary" onClick={() => setActiveTab('requests')}>
                    Request Access to Record
                  </button>
                }
              />
            </div>
          ) : (
            <div className="card card-flush">
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Record Name</th>
                      <th scope="col">Record ID</th>
                      <th scope="col">File Size</th>
                      <th scope="col">Access Status</th>
                      <th scope="col" style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeAuthorizedRecords.map((rec) => {
                      const recId = rec.record_id || rec.id;
                      const isDecrypting = decryptingRecordId === recId;
                      const countdown = formatRemainingCountdown(rec.grant_expires_at, nowMs);
                      return (
                        <tr key={recId}>
                          <td>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                              {(rec.file_type || '').startsWith('image/') ? (
                                <ImageIcon size={18} color="var(--teal)" aria-hidden="true" />
                              ) : (
                                <FileText size={18} color="var(--primary)" aria-hidden="true" />
                              )}
                              <div>
                                <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                                  {rec.filename || 'Clinical Record'}
                                </div>
                                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                  {rec.file_type || 'application/pdf'}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td>
                            <code className="mono-code">{`${recId.slice(0, 8)}...${recId.slice(-4)}`}</code>
                          </td>
                          <td className="tabular-nums" style={{ fontSize: '0.8125rem', fontFamily: 'var(--font-mono)' }}>
                            {formatBytes(rec.file_size)}
                          </td>
                          <td>
                            {rec.access_type === 'emergency' ? (
                              <span className="badge badge-danger-solid tabular-nums">
                                <Siren size={12} aria-hidden="true" />
                                <span>
                                  Emergency{countdown ? ` · ${countdown} left` : ''}
                                </span>
                              </span>
                            ) : (
                              <span className="badge badge-success tabular-nums">
                                <ShieldCheck size={12} aria-hidden="true" />
                                <span>Active Grant{countdown ? ` · ${countdown} left` : ''}</span>
                              </span>
                            )}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <div className="action-row" style={{ justifyContent: 'flex-end' }}>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => handleRunAiInsights(rec)}
                              >
                                <Sparkles size={14} color="var(--primary)" aria-hidden="true" />
                                <span>AI Insights</span>
                              </button>
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                onClick={() => handleDecryptAndOpen(rec)}
                                disabled={isDecrypting}
                              >
                                <Lock size={14} aria-hidden="true" />
                                <span>{isDecrypting ? 'Unwrapping...' : 'Decrypt & Open'}</span>
                              </button>
                            </div>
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
      )}

      {activeTab === 'ai' && (
        <div className="dashboard-stack" style={{ gap: '20px' }}>
          <AlertBanner
            variant="warning"
            icon={Sparkles}
            title="AI-generated summary — for reference only, not a diagnosis."
          >
            Ephemeral in-memory extraction &amp; advisory longitudinal analysis (INV-01, INV-09, Exception E2). Zero persistence of medical text.
          </AlertBanner>

          <div className="card card-compact">
            <div className="workspace-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <div className="icon-badge icon-badge-primary" aria-hidden="true">
                  <Activity size={20} />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text)' }}>
                    {aiSelectedRecord
                      ? (aiSelectedRecord.filename || 'Authorized Record')
                      : aiBatchResults.length > 0
                        ? `Full-Record AI Scan (${aiBatchResults.length} Documents)`
                        : 'Select Record or Scan Full Patient Record'}
                  </h3>
                  <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                    {aiSelectedRecord
                      ? `ID: ${aiSelectedRecord.record_id || aiSelectedRecord.id}`
                      : aiBatchResults.length > 0
                        ? 'Consolidated ephemeral extraction across all unlocked patient documents'
                        : 'Choose an active granted record or scan all authorized records together'}
                  </p>
                </div>
              </div>

              <div className="action-row">
                {activeAuthorizedRecords.length > 0 && (
                  <select
                    aria-label="Choose authorized record for AI analysis"
                    className="form-input"
                    style={{ width: 'auto', padding: '6px 12px', fontSize: '0.8125rem' }}
                    value={aiSelectedRecord ? (aiSelectedRecord.record_id || aiSelectedRecord.id) : ''}
                    onChange={(e) => {
                      const found = activeAuthorizedRecords.find((r) => (r.record_id || r.id) === e.target.value);
                      if (found) handleRunAiInsights(found);
                    }}
                  >
                    <option value="" disabled>
                      Choose single record...
                    </option>
                    {activeAuthorizedRecords.map((r) => (
                      <option key={r.record_id || r.id} value={r.record_id || r.id}>
                        {r.filename} ({formatBytes(r.file_size)})
                      </option>
                    ))}
                  </select>
                )}

                {activeAuthorizedRecords.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => handleScanAllRecordsAi()}
                    disabled={aiLoading}
                  >
                    <Sparkles size={14} aria-hidden="true" />
                    <span>Scan All Docs ({activeAuthorizedRecords.length})</span>
                  </button>
                )}

                {aiSelectedRecord && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => handleRunAiInsights(aiSelectedRecord)}
                    disabled={aiLoading}
                  >
                    <RefreshCw size={14} className={aiLoading ? 'spin' : ''} aria-hidden="true" />
                    <span>{aiLoading ? 'Analyzing...' : 'Re-Run AI'}</span>
                  </button>
                )}
              </div>
            </div>
          </div>

          {aiLoading ? (
            <div className="card" style={{ padding: '56px 24px', textAlign: 'center' }} aria-live="polite">
              <div className="spin" style={{ color: 'var(--primary)', display: 'inline-flex', marginBottom: '14px' }}>
                <RefreshCw size={34} aria-hidden="true" />
              </div>
              <h3 style={{ margin: '0 0 8px 0', fontSize: '1.125rem', fontWeight: 600, color: 'var(--text)' }}>
                {aiBatchProgress
                  ? `Scanning Full Patient Record (${aiBatchProgress.done} / ${aiBatchProgress.total})`
                  : 'Processing Ephemeral Clinical Analysis'}
              </h3>
              <p style={{ margin: '0 auto', fontSize: '0.875rem', color: 'var(--text-muted)', maxWidth: '460px' }}>
                Unwrapping record key in browser memory, streaming in-memory PDF/image extraction, running clinical summarization, and calculating longitudinal anomaly z-scores.
              </p>
            </div>
          ) : !aiSelectedRecord && aiBatchResults.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={Sparkles}
                iconTone="primary"
                title="No Record Selected for AI Insights"
                description="Select an authorized record from the dropdown above, click 'Scan All Docs' to analyze the full record set, or click 'AI Insights' next to any record."
                action={
                  <div className="action-row" style={{ justifyContent: 'center' }}>
                    {activeAuthorizedRecords.length > 0 && (
                      <button type="button" className="btn btn-primary" onClick={() => handleScanAllRecordsAi()}>
                        <Sparkles size={16} aria-hidden="true" />
                        <span>Scan All Docs ({activeAuthorizedRecords.length})</span>
                      </button>
                    )}
                    <button type="button" className="btn btn-secondary" onClick={() => setActiveTab('records')}>
                      View Authorized Records
                    </button>
                  </div>
                }
              />
            </div>
          ) : aiError && aiBatchResults.length === 0 ? (
            <AlertBanner
              variant="danger"
              title="AI Processing Error"
              action={
                <div className="action-row">
                  {String(aiError).includes('Emergency Triage Authority') && (
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => setActiveTab('keys')}>
                      Import ETA Key
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => (aiSelectedRecord ? handleRunAiInsights(aiSelectedRecord) : handleScanAllRecordsAi())}
                  >
                    Try Again
                  </button>
                </div>
              }
            >
              {aiError}
            </AlertBanner>
          ) : !aiSelectedRecord && aiBatchResults.length > 0 ? (
            <div className="dashboard-stack" style={{ gap: '20px' }}>
              <VitalsTrendChart analysisData={aiAnomalies || { metrics: {}, anomalies: [] }} />

              {aiAnomalies?.anomalies && aiAnomalies.anomalies.length > 0 && (
                <div
                  className="card dashboard-stack"
                  style={{
                    gap: '12px',
                    borderLeft: '4px solid var(--danger)',
                    marginBottom: 0
                  }}
                >
                  <div className="card-title" style={{ color: 'var(--danger-text)', fontSize: '0.9375rem' }}>
                    <AlertTriangle size={18} aria-hidden="true" />
                    <span>Detected Physiological Outliers Across Patient Record (|z| ≥ 2.0 or Critical Trend)</span>
                  </div>

                  <div className="dashboard-stack" style={{ gap: '8px' }}>
                    {aiAnomalies.anomalies.map((anom, idx) => (
                      <div
                        key={idx}
                        className="workspace-header"
                        style={{
                          padding: '10px 14px',
                          borderRadius: 'var(--radius-sm)',
                          background: 'var(--danger-light)',
                          border: '1px solid rgba(220, 38, 38, 0.2)',
                          gap: '8px'
                        }}
                      >
                        <div>
                          <span style={{ fontWeight: 600, color: 'var(--danger-text)', textTransform: 'capitalize' }}>
                            {anom.metric.replace('_', ' ')}
                          </span>
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.8125rem', marginLeft: '8px' }}>
                            {anom.message}
                          </span>
                        </div>
                        <div className="action-row">
                          <span className="badge badge-danger">z = {anom.z_score}</span>
                          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{anom.date}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {aiBatchResults.map((item) => {
                const rec = item.record;
                const recId = rec.record_id || rec.id;
                const countdown = formatRemainingCountdown(rec.grant_expires_at, nowMs);
                return (
                  <div key={recId} className="card dashboard-stack" style={{ gap: '14px', marginBottom: 0 }}>
                    <div className="workspace-header">
                      <div className="card-title">
                        {(rec.file_type || '').startsWith('image/') ? (
                          <ImageIcon size={20} color="var(--teal)" aria-hidden="true" />
                        ) : (
                          <FileText size={20} color="var(--primary)" aria-hidden="true" />
                        )}
                        <div>
                          <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 700, color: 'var(--text)' }}>
                            {rec.filename || 'Authorized Record'}
                          </h3>
                          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                            {rec.file_type || 'application/pdf'} · {formatBytes(rec.file_size)}
                            {countdown ? ` · ${countdown} left` : ''}
                          </div>
                        </div>
                      </div>

                      <div className="action-row">
                        {item.summary && (
                          <span className="badge badge-primary">
                            Engine: {item.summary.engine === 'biogpt' ? 'BioGPT Neural Model' : 'Deterministic Extractive Fallback'}
                          </span>
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleDecryptAndOpen(rec)}
                        >
                          <Lock size={14} aria-hidden="true" />
                          <span>Decrypt &amp; Open</span>
                        </button>
                      </div>
                    </div>

                    {item.error ? (
                      <AlertBanner
                        variant="danger"
                        action={
                          String(item.error).includes('Emergency Triage Authority') ? (
                            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setActiveTab('keys')}>
                              Import ETA Key
                            </button>
                          ) : null
                        }
                      >
                        {item.error}
                      </AlertBanner>
                    ) : (
                      <>
                        <div className="detail-tile">
                          <ul
                            style={{
                              margin: 0,
                              paddingLeft: '20px',
                              display: 'flex',
                              flexDirection: 'column',
                              gap: '8px',
                              fontSize: '0.9375rem',
                              color: 'var(--text)',
                              lineHeight: 1.55
                            }}
                          >
                            {item.summary?.summary?.map((bullet, idx) => (
                              <li key={idx} style={{ fontWeight: 500 }}>
                                {bullet}
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                          {item.summary?.disclaimer}
                        </div>
                      </>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="dashboard-stack" style={{ gap: '20px' }}>
              <div className="card dashboard-stack" style={{ gap: '16px', marginBottom: 0 }}>
                <div className="workspace-header">
                  <div className="card-title">
                    <FileText size={20} color="var(--primary)" aria-hidden="true" />
                    <h3 style={{ margin: 0, fontSize: '1.125rem', fontWeight: 700, color: 'var(--text)' }}>
                      Structured Clinical Summary
                    </h3>
                  </div>

                  <span className="badge badge-primary">
                    Engine: {aiSummary?.engine === 'biogpt' ? 'BioGPT Neural Model' : 'Deterministic Extractive Fallback'}
                  </span>
                </div>

                <div className="detail-tile">
                  <ul
                    style={{
                      margin: 0,
                      paddingLeft: '20px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '10px',
                      fontSize: '0.9375rem',
                      color: 'var(--text)',
                      lineHeight: 1.55
                    }}
                  >
                    {aiSummary?.summary?.map((bullet, idx) => (
                      <li key={idx} style={{ fontWeight: 500 }}>
                        {bullet}
                      </li>
                    ))}
                  </ul>
                </div>

                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                  {aiSummary?.disclaimer}
                </div>
              </div>

              <VitalsTrendChart analysisData={aiAnomalies || { metrics: {}, anomalies: [] }} />

              {aiAnomalies?.anomalies && aiAnomalies.anomalies.length > 0 && (
                <div
                  className="card dashboard-stack"
                  style={{
                    gap: '12px',
                    borderLeft: '4px solid var(--danger)',
                    marginBottom: 0
                  }}
                >
                  <div className="card-title" style={{ color: 'var(--danger-text)', fontSize: '0.9375rem' }}>
                    <AlertTriangle size={18} aria-hidden="true" />
                    <span>Detected Physiological Outliers (|z| ≥ 2.0 or Critical Trend)</span>
                  </div>

                  <div className="dashboard-stack" style={{ gap: '8px' }}>
                    {aiAnomalies.anomalies.map((anom, idx) => (
                      <div
                        key={idx}
                        className="workspace-header"
                        style={{
                          padding: '10px 14px',
                          borderRadius: 'var(--radius-sm)',
                          background: 'var(--danger-light)',
                          border: '1px solid rgba(220, 38, 38, 0.2)',
                          gap: '8px'
                        }}
                      >
                        <div>
                          <span style={{ fontWeight: 600, color: 'var(--danger-text)', textTransform: 'capitalize' }}>
                            {anom.metric.replace('_', ' ')}
                          </span>
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.8125rem', marginLeft: '8px' }}>
                            {anom.message}
                          </span>
                        </div>
                        <div className="action-row">
                          <span className="badge badge-danger">z = {anom.z_score}</span>
                          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{anom.date}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeTab === 'requests' && (
        <div className="dashboard-split-grid">
          <div className="card dashboard-stack" style={{ gap: '16px', marginBottom: 0, alignSelf: 'start' }}>
            <div>
              <h3 style={{ margin: '0 0 4px 0', fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text)' }}>
                Request Record Access
              </h3>
              <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                Enter the Record ID shared by the patient to request a time-limited key envelope.
              </p>
            </div>

            <form onSubmit={handleSendAccessRequest} className="dashboard-stack" style={{ gap: '14px' }}>
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label" htmlFor="request-rec-id">
                  Record ID (UUID v4)
                </label>
                <input
                  id="request-rec-id"
                  className="form-input"
                  placeholder="e.g. 550e8400-e29b-41d4-a716-446655440000"
                  value={requestRecordId}
                  onChange={(e) => setRequestRecordId(e.target.value)}
                  required
                />
              </div>

              <div className="form-group" style={{ marginBottom: 0 }}>
                <label className="form-label" htmlFor="request-reason">
                  Clinical Consultation Reason
                </label>
                <textarea
                  id="request-reason"
                  className="form-input"
                  rows={3}
                  value={requestReason}
                  onChange={(e) => setRequestReason(e.target.value)}
                  placeholder="Clinical consultation purpose"
                  required
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary btn-block"
                disabled={submittingRequest || !requestRecordId.trim()}
              >
                <Send size={16} aria-hidden="true" />
                <span>{submittingRequest ? 'Submitting...' : 'Send Access Request'}</span>
              </button>
            </form>
          </div>

          <div className="dashboard-stack" style={{ gap: '16px' }}>
            <div className="section-header-row" style={{ marginBottom: 0 }}>
              <h3 className="section-heading" style={{ fontSize: '1.0625rem' }}>
                Outgoing Access Requests
              </h3>
              <button type="button" onClick={fetchRequests} className="btn btn-secondary btn-sm">
                <RefreshCw size={14} className={loadingRequests ? 'spin' : ''} aria-hidden="true" />
                <span>Refresh</span>
              </button>
            </div>

            {loadingRequests ? (
              <div className="card">
                <SkeletonTable rows={3} />
              </div>
            ) : outgoingRequests.length === 0 ? (
              <div className="card">
                <EmptyState
                  icon={Clock}
                  iconTone="neutral"
                  title="No outgoing access requests submitted yet"
                  description="Submit a patient's Record ID on the left to initiate an encrypted access request."
                />
              </div>
            ) : (
              <div className="card card-flush">
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">Record</th>
                        <th scope="col">Reason</th>
                        <th scope="col">Requested At</th>
                        <th scope="col">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {outgoingRequests.map((req) => (
                        <tr key={req.request_id || req.record_id}>
                          <td>
                            <div style={{ fontWeight: 600, color: 'var(--text)' }}>
                              {req.record_filename || 'Record'}
                            </div>
                            <code style={{ fontSize: '0.7rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                              {req.record_id.slice(0, 8)}...
                            </code>
                          </td>
                          <td style={{ fontSize: '0.8125rem', color: 'var(--text)', maxWidth: '240px' }}>
                            {req.reason || 'Clinical Consultation'}
                          </td>
                          <td style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                            {req.requested_at ? new Date(req.requested_at).toLocaleString() : 'Recent'}
                          </td>
                          <td>
                            {req.status === 'approved' && <span className="badge badge-success">Approved</span>}
                            {req.status === 'pending' && <span className="badge badge-warning">Pending</span>}
                            {req.status === 'revoked' && <span className="badge badge-danger">Revoked</span>}
                            {req.status === 'rejected' && <span className="badge badge-danger">Rejected</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'keys' && (
        <div className="dashboard-split-grid wide-left">
          <div className="card dashboard-stack" style={{ gap: '16px', marginBottom: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div className="icon-badge icon-badge-teal" aria-hidden="true">
                <KeyRound size={20} />
              </div>
              <div>
                <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text)' }}>
                  Doctor RSA-OAEP Keypair
                </h3>
                <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  Recipient encryption keys
                </p>
              </div>
            </div>

            <div className="detail-tile" style={{ gap: '8px' }}>
              <div className="detail-tile-row">
                <span style={{ color: 'var(--text-muted)' }}>Algorithm:</span>
                <span style={{ fontWeight: 600 }}>RSA-OAEP-2048 / SHA-256</span>
              </div>
              <div className="detail-tile-row">
                <span style={{ color: 'var(--text-muted)' }}>Private Key Storage:</span>
                <span style={{ fontWeight: 600, color: 'var(--teal-text)' }}>IndexedDB (Non-extractable)</span>
              </div>
              <div className="detail-tile-row">
                <span style={{ color: 'var(--text-muted)' }}>Status:</span>
                <span style={{ fontWeight: 600, color: hasRegisteredKey ? 'var(--success-text)' : 'var(--warning-text)' }}>
                  {hasRegisteredKey ? 'Active & Registered' : 'Not Registered'}
                </span>
              </div>
              {keyFingerprint && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '4px' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>SPKI SHA-256 Fingerprint:</span>
                  <code className="mono-code" style={{ background: 'var(--surface)', padding: '6px 8px', overflowWrap: 'anywhere' }}>
                    {keyFingerprint}
                  </code>
                </div>
              )}
            </div>

            {hasRegisteredKey ? (
              <button
                type="button"
                className="btn btn-secondary btn-block"
                onClick={() => setShowReplaceModal(true)}
                disabled={generatingKey}
              >
                <KeyRound size={16} aria-hidden="true" />
                <span>Generate &amp; Replace Keypair</span>
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-primary btn-block"
                onClick={handleGenerateAndRegisterKey}
                disabled={generatingKey}
              >
                <KeyRound size={16} aria-hidden="true" />
                <span>{generatingKey ? 'Generating 2048-bit Key...' : 'Generate & Register RSA Key'}</span>
              </button>
            )}

            <div className="detail-tile" style={{ gap: '8px', marginTop: '4px' }}>
              <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text)' }}>
                Emergency Triage (ETA) Key
              </div>
              <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--text-muted)', lineHeight: 1.45 }}>
                Optional PKCS#8 private key (.pem) for break-glass emergency decryption when no bundled demo key is present.
              </p>
              <label className="btn btn-secondary btn-block" style={{ cursor: 'pointer', marginBottom: 0 }}>
                <KeyRound size={16} aria-hidden="true" />
                <span>Import ETA Private Key (.pem)</span>
                <input
                  type="file"
                  accept=".pem,text/plain"
                  onChange={handleImportEtaKey}
                  style={{ display: 'none' }}
                />
              </label>
            </div>
          </div>

          <div className="card dashboard-stack" style={{ gap: '14px', marginBottom: 0 }}>
            <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text)' }}>
              Security Architecture &amp; Custody Invariants
            </h3>
            <ul
              style={{
                margin: 0,
                paddingLeft: '20px',
                fontSize: '0.875rem',
                color: 'var(--text-muted)',
                lineHeight: 1.6,
                display: 'flex',
                flexDirection: 'column',
                gap: '8px'
              }}
            >
              <li>
                <strong>Non-Extractable Private Key (<code className="mono-code">INV-03</code>):</strong> Your RSA private key is generated with{' '}
                <code className="mono-code">extractable: false</code> inside Web Crypto and stored in IndexedDB. It cannot be exported or transmitted to the server.
              </li>
              <li>
                <strong>Client-Side Unwrapping:</strong> When opening an authorized record, your browser downloads the encrypted package and envelope, then unwraps the record&apos;s AES key directly in browser memory.
              </li>
              <li>
                <strong>Forward-Only Revocation:</strong> When a patient revokes access or a grant expires, the server blocks further retrieval of the package and envelope.
              </li>
            </ul>
          </div>
        </div>
      )}

      <Modal
        isOpen={showReplaceModal}
        onClose={() => setShowReplaceModal(false)}
        title="Replace RSA Keypair?"
        titleId="replace-rsa-modal-title"
        icon={AlertTriangle}
        iconTone="warning"
        maxWidth="480px"
        closeDisabled={generatingKey}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setShowReplaceModal(false)} disabled={generatingKey}>
              Cancel
            </button>
            <button type="button" className="btn btn-primary" onClick={handleGenerateAndRegisterKey} disabled={generatingKey}>
              {generatingKey ? 'Generating...' : 'Confirm & Replace Key'}
            </button>
          </>
        }
      >
        <div style={{ fontSize: '0.875rem', color: 'var(--text)', lineHeight: 1.5 }}>
          <p style={{ margin: '0 0 12px 0' }}>
            Generating a new RSA keypair will replace your registered public key on the server.
          </p>
          <p style={{ margin: 0, color: 'var(--danger-text)', fontWeight: 500 }}>
            Existing records wrapped to your previous key will become unreadable until the patient re-approves and wraps a new envelope for your new key fingerprint.
          </p>
        </div>
      </Modal>

      <Modal
        isOpen={Boolean(inspectRecord)}
        onClose={handleCloseViewer}
        title="Decrypted Health Record"
        subtitle="Recovered client-side in browser memory"
        titleId="decrypted-viewer-modal-title"
        icon={ShieldCheck}
        iconTone="teal"
        maxWidth="640px"
        footer={
          <button type="button" className="btn btn-secondary" onClick={handleCloseViewer}>
            Close &amp; Clear Memory
          </button>
        }
      >
        <div className="dashboard-stack" style={{ gap: '16px' }}>
          <div className="detail-tile" style={{ gap: '6px' }}>
            <div style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--text)', overflowWrap: 'anywhere' }}>
              {decryptedFilename}
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              Format: {decryptedMime} · Storage: IPFS Content-Addressed · Key: Unwrapped via RSA-OAEP
            </div>
          </div>

          {decryptedFileUrl && decryptedMime.startsWith('image/') && (
            <div style={{ textAlign: 'center', background: 'var(--surface-muted)', padding: '10px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)' }}>
              <img
                src={decryptedFileUrl}
                alt={decryptedFilename || 'Decrypted clinical image'}
                style={{ maxWidth: '100%', maxHeight: '320px', objectFit: 'contain', borderRadius: 'var(--radius-xs)' }}
              />
            </div>
          )}

          {decryptedFileUrl && (
            <div className="action-row">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  const targetRec = inspectRecord;
                  handleCloseViewer();
                  if (targetRec) {
                    handleRunAiInsights(targetRec);
                  }
                }}
              >
                <Sparkles size={16} color="var(--primary)" aria-hidden="true" />
                <span>Scan with AI</span>
              </button>
              <a
                href={decryptedFileUrl}
                download={decryptedFilename}
                className="btn btn-primary"
                style={{ flex: 1, justifyContent: 'center' }}
              >
                <Download size={16} aria-hidden="true" />
                <span>Download Plaintext File</span>
              </a>
              <a
                href={decryptedFileUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-secondary"
              >
                <ExternalLink size={16} aria-hidden="true" />
                <span>Open Preview</span>
              </a>
            </div>
          )}
        </div>
      </Modal>

      <BreakGlassModal
        isOpen={showBreakGlassModal}
        onClose={() => setShowBreakGlassModal(false)}
        onSuccess={(grant) => {
          const minutes = grant?.grant_minutes || 60;
          if (grant?.patient_id) {
            setEmergencyPatientContext(grant);
            setActiveTab('records');
            const count = grant.records_granted ?? grant.record_ids?.length ?? 0;
            showToast(
              `Emergency full-patient access unlocked (${count} record${count === 1 ? '' : 's'}) for ${minutes} minutes.`,
              'success'
            );
          } else {
            showToast(`Emergency break-glass access granted for ${minutes} minutes.`, 'success');
          }
          fetchRecords();
          setShowBreakGlassModal(false);
        }}
        defaultRecordId={breakGlassRecordId}
      />
    </div>
  );
}
