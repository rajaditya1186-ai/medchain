import React, { useState, useEffect } from 'react';
import { 
  KeyRound, 
  ShieldCheck, 
  Lock, 
  Clock, 
  AlertCircle, 
  FileText, 
  Download, 
  Send, 
  RefreshCw, 
  Check, 
  AlertTriangle, 
  X,
  Sparkles,
  ExternalLink,
  Activity,
  ChevronRight
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiClient } from '../api/client';
import { formatDoctorName, formatBytes } from '../utils/formatters';
import { 
  generateAndStoreDoctorKeys, 
  getDoctorPrivateKey, 
  getDoctorPublicKeyInfo, 
  unwrapRecordKey 
} from '../utils/keyVault';
import { decryptPackage } from '../utils/crypto';
import VitalsTrendChart from '../components/VitalsTrendChart';
import BreakGlassModal from '../components/BreakGlassModal';
import { getEtaPrivateKey } from '../utils/etaKey';

export default function DoctorDashboard() {
  const { user } = useAuth();
  const [activeTab, setActiveTab] = useState('records');
  const [loading, setLoading] = useState(false);
  const [toast, setToast] = useState(null);

  const [hasRegisteredKey, setHasRegisteredKey] = useState(false);
  const [keyFingerprint, setKeyFingerprint] = useState('');
  const [keyRegisteredAt, setKeyRegisteredAt] = useState('');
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
  const [decryptError, setDecryptError] = useState(null);

  const [aiSelectedRecord, setAiSelectedRecord] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiSummary, setAiSummary] = useState(null);
  const [aiAnomalies, setAiAnomalies] = useState(null);
  const [aiError, setAiError] = useState(null);
  const [showBreakGlassModal, setShowBreakGlassModal] = useState(false);
  const [breakGlassRecordId, setBreakGlassRecordId] = useState('');

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4500);
  };

  const checkLocalAndServerKeys = async () => {
    try {
      const localKeyInfo = await getDoctorPublicKeyInfo();
      if (localKeyInfo?.fingerprint) {
        setKeyFingerprint(localKeyInfo.fingerprint);
        setKeyRegisteredAt(localKeyInfo.createdAt);
        setHasRegisteredKey(true);
      } else if (user?.public_key_fingerprint) {
        setKeyFingerprint(user.public_key_fingerprint);
        setHasRegisteredKey(true);
      } else {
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

  const handleGenerateAndRegisterKey = async () => {
    setGeneratingKey(true);
    try {
      const keyInfo = await generateAndStoreDoctorKeys();
      const res = await apiClient.post('/users/me/public-key', {
        public_key: keyInfo.spkiBase64
      });

      setKeyFingerprint(res.public_key_fingerprint || keyInfo.fingerprint);
      setKeyRegisteredAt(res.registered_at || keyInfo.createdAt);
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
    setDecryptError(null);
    setDecryptedFileUrl(null);

    try {
      const recId = record.record_id || record.id;
      const resData = await apiClient.get(`/records/${recId}/package`);
      const { package: pkg, envelope } = resData;

      if (!envelope || !envelope.wrapped_key) {
        throw new Error('No recipient key envelope found for your doctor account on this record.');
      }

      let unwrappedAesKey;
      if (envelope.recipient_user_id === 'emergency_triage' || Boolean(envelope.eta_key_fingerprint)) {
        const etaPrivKey = await getEtaPrivateKey();
        unwrappedAesKey = await unwrapRecordKey(envelope.wrapped_key, etaPrivKey);
      } else {
        const rsaPrivKey = await getDoctorPrivateKey();
        if (!rsaPrivKey) {
          throw new Error('Your RSA private key was not found in this browser. Please generate and register a new keypair.');
        }
        unwrappedAesKey = await unwrapRecordKey(envelope.wrapped_key, rsaPrivKey);
      }

      const plaintextBytes = await decryptPackage(pkg, unwrappedAesKey);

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
      setDecryptError(msg);
      showToast(msg, 'error');
    } finally {
      setDecryptingRecordId(null);
    }
  };

  const handleRunAiInsights = async (record) => {
    const recId = record.record_id || record.id;
    setAiSelectedRecord(record);
    setActiveTab('ai');
    setAiLoading(true);
    setAiError(null);
    setAiSummary(null);
    setAiAnomalies(null);

    try {
      const resPackage = await apiClient.get(`/records/${recId}/package`);
      const { package: pkg, envelope } = resPackage;
      if (!envelope || !envelope.wrapped_key) {
        throw new Error('No active recipient key envelope found for this record.');
      }

      let unwrappedKey;
      if (envelope.recipient_user_id === 'emergency_triage') {
        const etaPrivKey = await getEtaPrivateKey();
        unwrappedKey = await unwrapRecordKey(envelope.wrapped_key, etaPrivKey);
      } else {
        const rsaPrivKey = await getDoctorPrivateKey();
        if (!rsaPrivKey) {
          throw new Error('RSA private key not found in browser IndexedDB. Please generate or restore keys in RSA Key tab.');
        }
        unwrappedKey = await unwrapRecordKey(envelope.wrapped_key, rsaPrivKey);
      }

      const plaintextBytes = await decryptPackage(pkg, unwrappedKey);

      const mimeType = record.file_type || 'application/pdf';
      const blob = new Blob([plaintextBytes], { type: mimeType });
      const filename = record.filename || 'report.pdf';

      const formData = new FormData();
      formData.append('record_id', recId);
      formData.append('file', blob, filename);
      formData.append('force_fallback', 'false');

      const summaryResponse = await apiClient.post('/ai/summarize', formData);
      setAiSummary(summaryResponse);

      const visitsToAnalyze = (summaryResponse?.visits && summaryResponse.visits.length > 0)
        ? summaryResponse.visits
        : [];

      if (visitsToAnalyze.length > 0) {
        const anomaliesResponse = await apiClient.post('/ai/anomalies', {
          record_id: recId,
          visits: visitsToAnalyze
        });
        setAiAnomalies({ ...anomaliesResponse, visits: visitsToAnalyze });
      } else {
        setAiAnomalies(null);
      }

      showToast('AI analysis completed successfully.', 'success');
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'AI processing failed';
      setAiError(msg);
      showToast(msg, 'error');
    } finally {
      setAiLoading(false);
    }
  };

  const handleCloseViewer = () => {
    if (decryptedFileUrl) {
      URL.revokeObjectURL(decryptedFileUrl);
    }
    setDecryptedFileUrl(null);
    setInspectRecord(null);
    setDecryptError(null);
  };

  const pendingRequestsCount = outgoingRequests.filter(r => r.status === 'pending').length;

  return (
    <div style={{ maxWidth: '1240px', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '24px' }}>
      {toast && (
        <div
          style={{
            position: 'fixed',
            bottom: '24px',
            right: '24px',
            zIndex: 100,
            padding: '12px 18px',
            borderRadius: '8px',
            background: toast.type === 'error' ? 'var(--danger-text, #B91C1C)' : 'var(--primary-dark, #0F172A)',
            color: '#FFFFFF',
            fontSize: '0.875rem',
            fontWeight: 500,
            boxShadow: 'var(--shadow-lg, 0 16px 32px rgba(15, 23, 42, 0.14))',
            display: 'flex',
            alignItems: 'center',
            gap: '10px'
          }}
          role="alert"
        >
          {toast.type === 'error' ? <AlertCircle size={18} /> : <Check size={18} />}
          <span>{toast.message}</span>
        </div>
      )}

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
        <div>
          <h1 style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--text, #0F172A)', margin: 0 }}>
            Clinician Workspace
          </h1>
          <p style={{ margin: '4px 0 0', fontSize: '0.9375rem', color: 'var(--text-muted, #475569)' }}>
            Welcome, {formatDoctorName(user?.name)}. Review patient records and access advisory clinical insights.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
          <span
            className={hasRegisteredKey ? 'badge badge-success' : 'badge badge-warning'}
            style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '6px 12px' }}
          >
            <KeyRound size={14} />
            <span>{hasRegisteredKey ? 'RSA Key Active' : 'Key Unregistered'}</span>
          </span>
          <button
            onClick={() => {
              fetchRecords();
              fetchRequests();
            }}
            className="btn btn-secondary"
            style={{ display: 'flex', alignItems: 'center', gap: '6px' }}
          >
            <RefreshCw size={14} className={loadingRecords || loadingRequests ? 'spin' : ''} />
            <span>Sync</span>
          </button>
        </div>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
          gap: '16px'
        }}
      >
        <div className="card" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-muted, #475569)' }}>
              RSA Key Status
            </span>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                background: hasRegisteredKey ? 'rgba(22, 163, 74, 0.1)' : 'rgba(217, 119, 6, 0.1)',
                color: hasRegisteredKey ? 'var(--success-text, #15803D)' : 'var(--warning-text, #B45309)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <KeyRound size={16} />
            </div>
          </div>
          <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--text, #0F172A)' }}>
            {hasRegisteredKey ? 'Registered' : 'Not Registered'}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
            {hasRegisteredKey ? (keyFingerprint ? `${keyFingerprint.slice(0, 10)}...` : 'Active') : 'Action required'}
          </div>
        </div>

        <div className="card" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-muted, #475569)' }}>
              Authorized Records
            </span>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                background: 'rgba(37, 99, 235, 0.1)',
                color: 'var(--primary, #2563EB)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <ShieldCheck size={16} />
            </div>
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--text, #0F172A)', fontVariantNumeric: 'tabular-nums' }}>
            {authorizedRecords.length}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
            Active patient-granted envelopes
          </div>
        </div>

        <div className="card" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-muted, #475569)' }}>
              Pending Requests
            </span>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                background: 'rgba(37, 99, 235, 0.1)',
                color: 'var(--primary, #2563EB)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <Clock size={16} />
            </div>
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: 700, color: 'var(--text, #0F172A)', fontVariantNumeric: 'tabular-nums' }}>
            {pendingRequestsCount}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
            Awaiting patient approval
          </div>
        </div>

        <div className="card" style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-muted, #475569)' }}>
              Emergency Access
            </span>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                background: 'rgba(220, 38, 38, 0.1)',
                color: 'var(--danger-text, #B91C1C)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <AlertTriangle size={16} />
            </div>
          </div>
          <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--text, #0F172A)' }}>
            Merkle ZKP
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
              Phase 9 Emergency Triage
            </span>
            <button
              type="button"
              onClick={() => { setBreakGlassRecordId(''); setShowBreakGlassModal(true); }}
              className="btn btn-danger"
              style={{
                background: '#DC2626',
                color: '#FFFFFF',
                fontSize: '0.75rem',
                fontWeight: 600,
                padding: '4px 10px',
                borderRadius: '6px'
              }}
            >
              Break-Glass
            </button>
          </div>
        </div>
      </div>

      <div
        style={{
          display: 'flex',
          gap: '8px',
          borderBottom: '1px solid var(--border, #E2E8F0)',
          paddingBottom: '2px'
        }}
      >
        <button
          onClick={() => setActiveTab('records')}
          style={{
            padding: '10px 18px',
            border: 'none',
            borderBottom: activeTab === 'records' ? '2px solid var(--primary, #2563EB)' : '2px solid transparent',
            background: 'transparent',
            color: activeTab === 'records' ? 'var(--primary, #2563EB)' : 'var(--text-muted, #475569)',
            fontWeight: 600,
            fontSize: '0.9375rem',
            cursor: 'pointer'
          }}
        >
          Authorized Records ({authorizedRecords.length})
        </button>
        <button
          onClick={() => setActiveTab('requests')}
          style={{
            padding: '10px 18px',
            border: 'none',
            borderBottom: activeTab === 'requests' ? '2px solid var(--primary, #2563EB)' : '2px solid transparent',
            background: 'transparent',
            color: activeTab === 'requests' ? 'var(--primary, #2563EB)' : 'var(--text-muted, #475569)',
            fontWeight: 600,
            fontSize: '0.9375rem',
            cursor: 'pointer'
          }}
        >
          Access Requests {pendingRequestsCount > 0 && `(${pendingRequestsCount})`}
        </button>
        <button
          onClick={() => setActiveTab('ai')}
          style={{
            padding: '10px 18px',
            border: 'none',
            borderBottom: activeTab === 'ai' ? '2px solid var(--primary, #2563EB)' : '2px solid transparent',
            background: 'transparent',
            color: activeTab === 'ai' ? 'var(--primary, #2563EB)' : 'var(--text-muted, #475569)',
            fontWeight: 600,
            fontSize: '0.9375rem',
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '6px'
          }}
        >
          <Sparkles size={16} />
          <span>AI Insights</span>
        </button>
        <button
          onClick={() => setActiveTab('keys')}
          style={{
            padding: '10px 18px',
            border: 'none',
            borderBottom: activeTab === 'keys' ? '2px solid var(--primary, #2563EB)' : '2px solid transparent',
            background: 'transparent',
            color: activeTab === 'keys' ? 'var(--primary, #2563EB)' : 'var(--text-muted, #475569)',
            fontWeight: 600,
            fontSize: '0.9375rem',
            cursor: 'pointer'
          }}
        >
          RSA Key Management
        </button>
      </div>

      {activeTab === 'records' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <h2 style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)', margin: 0 }}>
              Records With Active Patient Grants
            </h2>
            <button
              onClick={fetchRecords}
              className="btn btn-secondary"
              style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem', padding: '6px 12px' }}
            >
              <RefreshCw size={14} className={loadingRecords ? 'spin' : ''} />
              <span>Refresh</span>
            </button>
          </div>

          {loadingRecords ? (
            <div className="card" style={{ padding: '36px', textAlign: 'center', color: 'var(--text-muted, #475569)' }}>
              Loading authorized records...
            </div>
          ) : authorizedRecords.length === 0 ? (
            <div className="card" style={{ padding: '48px 24px', textAlign: 'center', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '12px' }}>
              <div
                style={{
                  width: '48px',
                  height: '48px',
                  borderRadius: '50%',
                  background: 'var(--surface-muted, #F1F5F9)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: 'var(--text-muted, #475569)'
                }}
              >
                <FileText size={24} />
              </div>
              <h3 style={{ margin: 0, fontSize: '1rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                No Authorized Records Yet
              </h3>
              <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--text-muted, #475569)', maxWidth: '420px' }}>
                Ask patients for their Record ID or scan their Share QR code to submit an access request. Once approved, records appear here ready for client-side decryption.
              </p>
              <button
                className="btn btn-primary"
                onClick={() => setActiveTab('requests')}
                style={{ marginTop: '8px' }}
              >
                Request Access to Record
              </button>
            </div>
          ) : (
            <div className="card" style={{ overflow: 'hidden' }}>
              <div className="table-responsive">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Record Name</th>
                      <th>Record ID</th>
                      <th>File Size</th>
                      <th>Access Status</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {authorizedRecords.map((rec) => {
                      const recId = rec.record_id || rec.id;
                      const isDecrypting = decryptingRecordId === recId;
                      return (
                        <tr key={recId}>
                          <td>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                              <FileText size={18} style={{ color: 'var(--primary, #2563EB)' }} />
                              <div>
                                <div style={{ fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                                  {rec.filename || 'Clinical Record'}
                                </div>
                                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                                  {rec.file_type || 'application/pdf'}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td>
                            <code style={{ fontFamily: 'monospace', fontSize: '0.75rem', background: 'var(--surface-muted)', padding: '2px 6px', borderRadius: '4px' }}>
                              {`${recId.slice(0, 8)}...${recId.slice(-4)}`}
                            </code>
                          </td>
                          <td style={{ fontSize: '0.8125rem', fontFamily: 'monospace' }}>
                            {formatBytes(rec.file_size)}
                          </td>
                          <td>
                            <span className="badge badge-success" style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                              <ShieldCheck size={12} />
                              <span>Active Grant</span>
                            </span>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <div style={{ display: 'inline-flex', gap: '8px', alignItems: 'center' }}>
                              <button
                                className="btn btn-secondary"
                                style={{ padding: '6px 12px', fontSize: '0.8125rem', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                                onClick={() => handleRunAiInsights(rec)}
                              >
                                <Sparkles size={14} color="var(--primary, #2563EB)" />
                                <span>AI Insights</span>
                              </button>
                              <button
                                className="btn btn-primary"
                                style={{ padding: '6px 12px', fontSize: '0.8125rem', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                                onClick={() => handleDecryptAndOpen(rec)}
                                disabled={isDecrypting}
                              >
                                <Lock size={14} />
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
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div
            style={{
              padding: '14px 18px',
              borderRadius: '8px',
              background: 'rgba(217, 119, 6, 0.08)',
              border: '1px solid rgba(217, 119, 6, 0.3)',
              color: 'var(--warning-text, #B45309)',
              display: 'flex',
              alignItems: 'center',
              gap: '12px',
              boxShadow: 'var(--shadow-sm)'
            }}
            role="alert"
          >
            <Sparkles size={22} style={{ flexShrink: 0 }} />
            <div>
              <div style={{ fontWeight: 700, fontSize: '0.9375rem' }}>
                AI-generated summary — for reference only, not a diagnosis.
              </div>
              <div style={{ fontSize: '0.8125rem', marginTop: '2px', opacity: 0.9 }}>
                Ephemeral in-memory extraction & advisory longitudinal analysis (INV-01, INV-09, Exception E2). Zero persistence of medical text.
              </div>
            </div>
          </div>

          <div className="card" style={{ padding: '18px 20px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div
                style={{
                  width: '40px',
                  height: '40px',
                  borderRadius: '10px',
                  background: 'rgba(37, 99, 235, 0.1)',
                  color: 'var(--primary, #2563EB)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center'
                }}
              >
                <Activity size={22} />
              </div>
              <div>
                <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                  {aiSelectedRecord ? (aiSelectedRecord.filename || 'Authorized Record') : 'Select Record for AI Analysis'}
                </h3>
                <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
                  {aiSelectedRecord ? `ID: ${aiSelectedRecord.record_id || aiSelectedRecord.id}` : 'Choose an active granted record to analyze'}
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              {authorizedRecords.length > 0 && (
                <select
                  className="form-input"
                  style={{ width: 'auto', padding: '6px 12px', fontSize: '0.8125rem' }}
                  value={aiSelectedRecord ? (aiSelectedRecord.record_id || aiSelectedRecord.id) : ''}
                  onChange={(e) => {
                    const found = authorizedRecords.find(r => (r.record_id || r.id) === e.target.value);
                    if (found) handleRunAiInsights(found);
                  }}
                >
                  <option value="" disabled>Choose record...</option>
                  {authorizedRecords.map(r => (
                    <option key={r.record_id || r.id} value={r.record_id || r.id}>
                      {r.filename} ({formatBytes(r.file_size)})
                    </option>
                  ))}
                </select>
              )}

              {aiSelectedRecord && (
                <button
                  className="btn btn-secondary"
                  style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem', padding: '6px 12px' }}
                  onClick={() => handleRunAiInsights(aiSelectedRecord)}
                  disabled={aiLoading}
                >
                  <RefreshCw size={14} className={aiLoading ? 'spin' : ''} />
                  <span>{aiLoading ? 'Analyzing...' : 'Re-Run AI'}</span>
                </button>
              )}
            </div>
          </div>

          {aiLoading ? (
            <div className="card" style={{ padding: '60px 24px', textAlign: 'center', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '14px' }}>
              <div className="spin" style={{ color: 'var(--primary, #2563EB)' }}>
                <RefreshCw size={36} />
              </div>
              <h3 style={{ margin: 0, fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                Processing Ephemeral Clinical Analysis
              </h3>
              <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--text-muted, #475569)', maxWidth: '440px' }}>
                Unwrapping record key in browser memory, streaming in-memory PDF extraction, running clinical summarization, and calculating longitudinal anomaly z-scores.
              </p>
            </div>
          ) : !aiSelectedRecord ? (
            <div className="card" style={{ padding: '48px 24px', textAlign: 'center', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '12px' }}>
              <Sparkles size={36} color="var(--primary, #2563EB)" />
              <h3 style={{ margin: 0, fontSize: '1rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                No Record Selected for AI Insights
              </h3>
              <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--text-muted, #475569)', maxWidth: '420px' }}>
                Select an authorized record from the dropdown above or click "AI Insights" next to any record in the Authorized Records tab.
              </p>
              <button
                className="btn btn-primary"
                onClick={() => setActiveTab('records')}
                style={{ marginTop: '8px' }}
              >
                View Authorized Records
              </button>
            </div>
          ) : aiError ? (
            <div className="card" style={{ padding: '36px', textAlign: 'center', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '12px' }}>
              <AlertCircle size={32} color="var(--danger-text, #B91C1C)" />
              <h3 style={{ margin: 0, fontSize: '1rem', fontWeight: 600, color: 'var(--danger-text, #B91C1C)' }}>
                AI Processing Error
              </h3>
              <p style={{ margin: 0, fontSize: '0.875rem', color: 'var(--text-muted, #475569)' }}>
                {aiError}
              </p>
              <button
                className="btn btn-secondary"
                onClick={() => handleRunAiInsights(aiSelectedRecord)}
              >
                Try Again
              </button>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <FileText size={20} color="var(--primary, #2563EB)" />
                    <h3 style={{ margin: 0, fontSize: '1.125rem', fontWeight: 700, color: 'var(--text, #0F172A)' }}>
                      Structured Clinical Summary
                    </h3>
                  </div>

                  <span
                    className="badge"
                    style={{
                      background: 'rgba(37, 99, 235, 0.08)',
                      color: 'var(--primary, #2563EB)',
                      border: '1px solid rgba(37, 99, 235, 0.25)',
                      padding: '4px 10px',
                      fontSize: '0.75rem',
                      fontWeight: 600
                    }}
                  >
                    Engine: {aiSummary?.engine === 'biogpt' ? 'BioGPT Neural Model' : 'Deterministic Extractive Fallback'}
                  </span>
                </div>

                <div
                  style={{
                    background: 'var(--canvas, #F8FAFC)',
                    border: '1px solid var(--border, #E2E8F0)',
                    borderRadius: '8px',
                    padding: '16px 20px'
                  }}
                >
                  <ul style={{ margin: 0, paddingLeft: '20px', display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.9375rem', color: 'var(--text, #0F172A)', lineHeight: 1.55 }}>
                    {aiSummary?.summary?.map((bullet, idx) => (
                      <li key={idx} style={{ fontWeight: 500 }}>
                        {bullet}
                      </li>
                    ))}
                  </ul>
                </div>

                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)', fontStyle: 'italic' }}>
                  {aiSummary?.disclaimer}
                </div>
              </div>

              {aiAnomalies && (
                <VitalsTrendChart analysisData={aiAnomalies} visits={aiAnomalies?.visits || []} />
              )}

              {aiAnomalies?.anomalies && aiAnomalies.anomalies.length > 0 && (
                <div
                  className="card"
                  style={{
                    padding: '20px',
                    borderLeft: '4px solid var(--danger, #DC2626)',
                    background: '#FFFFFF',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '12px'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--danger-text, #B91C1C)', fontWeight: 700, fontSize: '0.9375rem' }}>
                    <AlertTriangle size={18} />
                    <span>Detected Physiological Outliers (|z| ≥ 2.0 or Critical Trend)</span>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {aiAnomalies.anomalies.map((anom, idx) => (
                      <div
                        key={idx}
                        style={{
                          padding: '10px 14px',
                          borderRadius: '6px',
                          background: 'rgba(220, 38, 38, 0.05)',
                          border: '1px solid rgba(220, 38, 38, 0.2)',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          flexWrap: 'wrap',
                          gap: '8px'
                        }}
                      >
                        <div>
                          <span style={{ fontWeight: 600, color: 'var(--danger-text, #B91C1C)', textTransform: 'capitalize' }}>
                            {anom.metric.replace('_', ' ')}
                          </span>
                          <span style={{ color: 'var(--text-muted, #475569)', fontSize: '0.8125rem', marginLeft: '8px' }}>
                            {anom.message}
                          </span>
                        </div>
                        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                          <span className="badge badge-danger">z = {anom.z_score}</span>
                          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>{anom.date}</span>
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
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(300px, 380px) 1fr', gap: '24px' }}>
          <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div>
              <h3 style={{ margin: '0 0 4px 0', fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                Request Record Access
              </h3>
              <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
                Enter the Record ID shared by the patient to request a time-limited key envelope.
              </p>
            </div>

            <form onSubmit={handleSendAccessRequest} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div className="form-group">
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

              <div className="form-group">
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
                className="btn btn-primary"
                disabled={submittingRequest || !requestRecordId.trim()}
                style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}
              >
                <Send size={16} />
                <span>{submittingRequest ? 'Submitting...' : 'Send Access Request'}</span>
              </button>
            </form>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                Outgoing Access Requests
              </h3>
              <button
                onClick={fetchRequests}
                className="btn btn-secondary"
                style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem', padding: '6px 12px' }}
              >
                <RefreshCw size={14} className={loadingRequests ? 'spin' : ''} />
                <span>Refresh</span>
              </button>
            </div>

            {loadingRequests ? (
              <div className="card" style={{ padding: '36px', textAlign: 'center', color: 'var(--text-muted, #475569)' }}>
                Loading request history...
              </div>
            ) : outgoingRequests.length === 0 ? (
              <div className="card" style={{ padding: '36px', textAlign: 'center', color: 'var(--text-muted, #475569)' }}>
                No outgoing access requests submitted yet.
              </div>
            ) : (
              <div className="card" style={{ overflow: 'hidden' }}>
                <div className="table-responsive">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Record</th>
                        <th>Reason</th>
                        <th>Requested At</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {outgoingRequests.map((req) => (
                        <tr key={req.request_id || req.record_id}>
                          <td>
                            <div style={{ fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                              {req.record_filename || 'Record'}
                            </div>
                            <code style={{ fontSize: '0.6875rem', fontFamily: 'monospace', color: 'var(--text-muted, #475569)' }}>
                              {req.record_id.slice(0, 8)}...
                            </code>
                          </td>
                          <td style={{ fontSize: '0.8125rem', color: 'var(--text, #0F172A)', maxWidth: '240px' }}>
                            {req.reason || 'Clinical Consultation'}
                          </td>
                          <td style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                            {req.requested_at ? new Date(req.requested_at).toLocaleString() : 'Recent'}
                          </td>
                          <td>
                            {req.status === 'approved' && (
                              <span className="badge badge-success">Approved</span>
                            )}
                            {req.status === 'pending' && (
                              <span className="badge badge-warning">Pending</span>
                            )}
                            {req.status === 'revoked' && (
                              <span className="badge badge-danger">Revoked</span>
                            )}
                            {req.status === 'rejected' && (
                              <span className="badge badge-danger">Rejected</span>
                            )}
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
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(320px, 460px) 1fr', gap: '24px' }}>
          <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <div
                style={{
                  width: '40px',
                  height: '40px',
                  borderRadius: '10px',
                  background: 'rgba(13, 148, 136, 0.1)',
                  color: 'var(--teal-text, #0F766E)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center'
                }}
              >
                <KeyRound size={22} />
              </div>
              <div>
                <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
                  Doctor RSA-OAEP Keypair
                </h3>
                <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
                  Recipient encryption keys
                </p>
              </div>
            </div>

            <div
              style={{
                padding: '14px',
                borderRadius: '8px',
                background: 'var(--canvas, #F8FAFC)',
                border: '1px solid var(--border, #E2E8F0)',
                display: 'flex',
                flexDirection: 'column',
                gap: '8px',
                fontSize: '0.8125rem'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted, #475569)' }}>Algorithm:</span>
                <span style={{ fontWeight: 600 }}>RSA-OAEP-2048 / SHA-256</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted, #475569)' }}>Private Key Storage:</span>
                <span style={{ fontWeight: 600, color: 'var(--teal-text, #0F766E)' }}>IndexedDB (Non-extractable)</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--text-muted, #475569)' }}>Status:</span>
                <span style={{ fontWeight: 600, color: hasRegisteredKey ? 'var(--success-text, #15803D)' : 'var(--warning-text, #B45309)' }}>
                  {hasRegisteredKey ? 'Active & Registered' : 'Not Registered'}
                </span>
              </div>
              {keyFingerprint && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '4px' }}>
                  <span style={{ color: 'var(--text-muted, #475569)' }}>SPKI SHA-256 Fingerprint:</span>
                  <code style={{ fontFamily: 'monospace', fontSize: '0.75rem', background: '#FFFFFF', padding: '6px', borderRadius: '4px', border: '1px solid var(--border)', wordBreak: 'break-all' }}>
                    {keyFingerprint}
                  </code>
                </div>
              )}
            </div>

            {hasRegisteredKey ? (
              <button
                className="btn btn-secondary"
                onClick={() => setShowReplaceModal(true)}
                disabled={generatingKey}
                style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}
              >
                <KeyRound size={16} />
                <span>Generate & Replace Keypair</span>
              </button>
            ) : (
              <button
                className="btn btn-primary"
                onClick={handleGenerateAndRegisterKey}
                disabled={generatingKey}
                style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}
              >
                <KeyRound size={16} />
                <span>{generatingKey ? 'Generating 2048-bit Key...' : 'Generate & Register RSA Key'}</span>
              </button>
            )}
          </div>

          <div className="card" style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 600, color: 'var(--text, #0F172A)' }}>
              Security Architecture & Custody Invariants
            </h3>
            <ul style={{ margin: 0, paddingLeft: '20px', fontSize: '0.875rem', color: 'var(--text-muted, #475569)', lineHeight: 1.6, display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <li>
                <strong>Non-Extractable Private Key (<code>INV-03</code>):</strong> Your RSA private key is generated with <code>extractable: false</code> inside Web Crypto and stored in IndexedDB. It cannot be exported or transmitted to the server.
              </li>
              <li>
                <strong>Client-Side Unwrapping:</strong> When opening an authorized record, your browser downloads the encrypted package and envelope, then unwraps the record's AES key directly in browser memory.
              </li>
              <li>
                <strong>Forward-Only Revocation:</strong> When a patient revokes access or a grant expires, the server blocks further retrieval of the package and envelope.
              </li>
            </ul>
          </div>
        </div>
      )}

      {showReplaceModal && (
        <div className="modal-backdrop" onClick={() => setShowReplaceModal(false)} role="dialog" aria-modal="true">
          <div className="modal-card" style={{ maxWidth: '480px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: 'rgba(217, 119, 6, 0.1)',
                    color: 'var(--warning-text, #B45309)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center'
                  }}
                >
                  <AlertTriangle size={20} />
                </div>
                <h2 style={{ fontSize: '1.125rem', fontWeight: 600, margin: 0, color: 'var(--text)' }}>
                  Replace RSA Keypair?
                </h2>
              </div>
              <button className="btn-icon" onClick={() => setShowReplaceModal(false)}>
                <X size={20} />
              </button>
            </div>
            <div style={{ padding: '20px 24px', fontSize: '0.875rem', color: 'var(--text, #0F172A)', lineHeight: 1.5 }}>
              <p style={{ margin: '0 0 12px 0' }}>
                Generating a new RSA keypair will replace your registered public key on the server.
              </p>
              <p style={{ margin: 0, color: 'var(--danger-text, #B91C1C)', fontWeight: 500 }}>
                Existing records wrapped to your previous key will become unreadable until the patient re-approves and wraps a new envelope for your new key fingerprint.
              </p>
            </div>
            <div className="modal-footer" style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
              <button className="btn btn-secondary" onClick={() => setShowReplaceModal(false)}>
                Cancel
              </button>
              <button
                className="btn btn-primary"
                onClick={handleGenerateAndRegisterKey}
                disabled={generatingKey}
              >
                {generatingKey ? 'Generating...' : 'Confirm & Replace Key'}
              </button>
            </div>
          </div>
        </div>
      )}

      {inspectRecord && (
        <div className="modal-backdrop" onClick={handleCloseViewer} role="dialog" aria-modal="true">
          <div className="modal-card" style={{ maxWidth: '640px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div className="icon-badge icon-badge-teal">
                  <ShieldCheck size={20} />
                </div>
                <div>
                  <h2 style={{ fontSize: '1.125rem', fontWeight: 600, margin: 0, color: 'var(--text)' }}>
                    Decrypted Health Record
                  </h2>
                  <p style={{ margin: 0, fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    Recovered client-side in browser memory
                  </p>
                </div>
              </div>
              <button className="btn-icon" onClick={handleCloseViewer}>
                <X size={20} />
              </button>
            </div>

            <div style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ padding: '14px', borderRadius: '8px', background: 'var(--surface-muted)', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <div style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--text)' }}>
                  {decryptedFilename}
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  Format: {decryptedMime} · Storage: IPFS Content-Addressed · Key: Unwrapped via RSA-OAEP
                </div>
              </div>

              {decryptedFileUrl && (
                <div style={{ display: 'flex', gap: '10px', marginTop: '8px' }}>
                  <a
                    href={decryptedFileUrl}
                    download={decryptedFilename}
                    className="btn btn-primary"
                    style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}
                  >
                    <Download size={16} />
                    <span>Download Plaintext File</span>
                  </a>
                  <a
                    href={decryptedFileUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-secondary"
                    style={{ display: 'flex', alignItems: 'center', gap: '6px' }}
                  >
                    <ExternalLink size={16} />
                    <span>Open Preview</span>
                  </a>
                </div>
              )}
            </div>

            <div className="modal-footer" style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button className="btn btn-secondary" onClick={handleCloseViewer}>
                Close & Clear Memory
              </button>
            </div>
          </div>
        </div>
      )}

      <BreakGlassModal
        isOpen={showBreakGlassModal}
        onClose={() => setShowBreakGlassModal(false)}
        onSuccess={(grant) => {
          showToast('Emergency break-glass access granted for 60 minutes.', 'success');
          fetchAuthorizedRecords();
          setShowBreakGlassModal(false);
        }}
        defaultRecordId={breakGlassRecordId}
      />
    </div>
  );
}
