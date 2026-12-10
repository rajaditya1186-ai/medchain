import React, { useState, useEffect } from 'react';
import { AlertTriangle, Siren, CheckCircle2, Cpu, Users, FileKey2 } from 'lucide-react';
import { apiClient } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { preloadZkpArtifacts, proveEmergencyTriage } from '../utils/snarkjsLoader';
import { Modal, AlertBanner, TabNav } from './ui';

async function computeFieldHashBrowser(str) {
  const enc = new TextEncoder();
  const digest = await window.crypto.subtle.digest('SHA-256', enc.encode(String(str)));
  const bytes = new Uint8Array(digest).slice(0, 31);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return BigInt('0x' + hex).toString();
}

export default function BreakGlassModal({
  isOpen,
  onClose,
  onSuccess,
  defaultRecordId = '',
  defaultScope = ''
}) {
  const { user } = useAuth();
  const [scope, setScope] = useState(defaultScope || (defaultRecordId ? 'record' : 'patient'));
  const [recordId, setRecordId] = useState(defaultRecordId);
  const [patientIdentifier, setPatientIdentifier] = useState('');
  const [reason, setReason] = useState('Acute Trauma Resuscitation');
  const [activeRoot, setActiveRoot] = useState('');
  const [loadingRoot, setLoadingRoot] = useState(false);
  const [inputMode, setInputMode] = useState('generate');
  const [selectedCredIdx, setSelectedCredIdx] = useState(0);
  const [pastedJson, setPastedJson] = useState('');
  const [isProving, setIsProving] = useState(false);
  const [provingStep, setProvingStep] = useState('');
  const [proofData, setProofData] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);
  const [grantSuccess, setGrantSuccess] = useState(null);

  useEffect(() => {
    if (isOpen) {
      const nextScope = defaultScope || (defaultRecordId ? 'record' : 'patient');
      setScope(nextScope);
      setRecordId(defaultRecordId || '');
      setPatientIdentifier('');
      setErrorMsg(null);
      setGrantSuccess(null);
      setProofData(null);
      fetchMerkleRoot();
      preloadZkpArtifacts().catch(() => {});
    }
  }, [isOpen, defaultRecordId, defaultScope]);

  const fetchMerkleRoot = async () => {
    setLoadingRoot(true);
    try {
      const res = await apiClient.get('/zkp/merkle-root');
      if (res && res.merkle_root) {
        setActiveRoot(res.merkle_root);
      }
    } catch (err) {
      setActiveRoot('Failed to load active root');
    } finally {
      setLoadingRoot(false);
    }
  };

  if (!isOpen) return null;

  const buildBindingTarget = () => {
    if (scope === 'patient') {
      const cleanIdent = patientIdentifier.trim().toLowerCase();
      return cleanIdent ? `patient-full:${cleanIdent}` : '';
    }
    return recordId.trim();
  };

  const handleScopeChange = (nextScope) => {
    setScope(nextScope);
    setProofData(null);
    setErrorMsg(null);
  };

  const handleGenerateProof = async () => {
    setErrorMsg(null);
    const bindingTarget = buildBindingTarget();
    if (!bindingTarget) {
      setErrorMsg(
        scope === 'patient'
          ? 'Please enter the patient email, patient ID, or any of their record IDs.'
          : 'Please specify a valid Target Record ID.'
      );
      return;
    }
    if (!reason.trim()) {
      setErrorMsg('Clinical emergency justification is mandatory.');
      return;
    }

    setIsProving(true);
    setProvingStep('Loading emergency authority Merkle tree & ZKP artifacts...');

    try {
      const { treeData } = await preloadZkpArtifacts();
      if (!treeData || !Array.isArray(treeData.credentials) || treeData.credentials.length === 0) {
        throw new Error('Development demo credentials are excluded from this build. Switch to Manual CLI Verification tab.');
      }
      const cred = treeData.credentials[selectedCredIdx] || treeData.credentials[0];
      if (!cred) {
        throw new Error('Selected emergency credential index not found in tree.');
      }

      setProvingStep('Generating Groth16 Zero-Knowledge proof in browser...');
      const doctorId = user?.id || user?.user_id || 'doctor-emergency';
      const [recordIdHash, doctorIdHash] = await Promise.all([
        computeFieldHashBrowser(bindingTarget),
        computeFieldHashBrowser(doctorId)
      ]);
      const nowEpoch = Math.floor(Date.now() / 1000);

      const circuitInput = {
        credential_secret: String(cred.secret),
        license_salt: String(cred.salt),
        path_elements: cred.path_elements,
        path_indices: cred.path_indices,
        merkle_root: String(treeData.merkle_root),
        record_id_hash: recordIdHash,
        doctor_id_hash: doctorIdHash,
        issued_at: String(nowEpoch)
      };

      const { proof, publicSignals } = await proveEmergencyTriage(circuitInput);

      setProofData({
        proof,
        publicSignals,
        target: bindingTarget,
        doctor_id: doctorId,
        issued_at: nowEpoch,
        nullifier: publicSignals[0]
      });
      setProvingStep('Groth16 Zero-Knowledge proof generated successfully.');
    } catch (err) {
      setErrorMsg(err.message || 'Proof computation failed. Use Manual CLI Verification tab.');
    } finally {
      setIsProving(false);
    }
  };

  const handleVerifyAndRequestGrant = async () => {
    setErrorMsg(null);
    const bindingTarget = buildBindingTarget();
    if (!bindingTarget) {
      setErrorMsg(
        scope === 'patient'
          ? 'Please enter the patient email, patient ID, or any of their record IDs.'
          : 'Please specify a valid Target Record ID.'
      );
      return;
    }

    let proofPayload = null;

    if (inputMode === 'paste') {
      try {
        const parsed = JSON.parse(pastedJson);
        if (!parsed.proof || (!parsed.publicSignals && !parsed.public_signals)) {
          throw new Error('Pasted JSON must contain "proof" and "publicSignals" properties.');
        }
        proofPayload = {
          proof: parsed.proof,
          public_signals: parsed.publicSignals || parsed.public_signals
        };
      } catch (err) {
        setErrorMsg(`Invalid JSON format: ${err.message}`);
        return;
      }
    } else {
      if (!proofData) {
        setErrorMsg('Please click "Generate Security Proof" first or switch to paste mode.');
        return;
      }
      if (proofData.target !== bindingTarget) {
        setErrorMsg('Target patient or record changed after proof generation. Please re-click "Generate Security Proof".');
        return;
      }
      proofPayload = {
        proof: proofData.proof,
        public_signals: proofData.publicSignals
      };
    }

    setIsSubmitting(true);
    try {
      const res = scope === 'patient'
        ? await apiClient.post('/zkp/emergency-access/patient', {
            patient_identifier: patientIdentifier.trim(),
            proof: proofPayload.proof,
            public_signals: proofPayload.public_signals,
            reason: reason.trim()
          })
        : await apiClient.post('/zkp/emergency-access', {
            record_id: recordId.trim(),
            proof: proofPayload.proof,
            public_signals: proofPayload.public_signals,
            reason: reason.trim()
          });

      setGrantSuccess(res);
      if (onSuccess) {
        onSuccess(res);
      }
    } catch (err) {
      const detail = err.response?.data?.detail || err.message || 'Emergency verification rejected.';
      setErrorMsg(`Proof rejected: ${detail}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const scopeModes = [
    { id: 'patient', label: 'All Records of Patient (One Request)', icon: Users },
    { id: 'record', label: 'Single Medical Record', icon: FileKey2 }
  ];

  const proofModes = [
    { id: 'generate', label: 'Automatic (Instant in Browser)' },
    { id: 'paste', label: 'Manual CLI Verification (Paste Code)' }
  ];

  const footerContent = grantSuccess ? (
    <button type="button" onClick={onClose} className="btn btn-primary" style={{ minWidth: '120px' }}>
      Done
    </button>
  ) : (
    <>
      <button
        type="button"
        onClick={onClose}
        disabled={isSubmitting || isProving}
        className="btn btn-secondary"
      >
        Cancel
      </button>
      <button
        type="button"
        onClick={handleVerifyAndRequestGrant}
        disabled={isSubmitting || isProving}
        aria-busy={isSubmitting}
        className="btn btn-danger"
      >
        <AlertTriangle size={18} aria-hidden="true" />
        <span>{isSubmitting ? 'Verifying on Server...' : 'Verify & Unlock Emergency Access'}</span>
      </button>
    </>
  );

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Emergency Break-Glass Access"
      subtitle="Emergency access is logged permanently on-chain and expires in 60 minutes."
      titleId="break-glass-title"
      icon={Siren}
      iconTone="danger"
      headerVariant="danger"
      maxWidth="680px"
      closeLabel="Close emergency dialog"
      closeDisabled={isSubmitting || isProving}
      footer={footerContent}
    >
      <div className="profile-edit-field" style={{ background: 'var(--canvas)', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', padding: '12px 16px' }}>
        <div className="profile-field-label-row">
          <span className="profile-field-label">
            Emergency Authority Registry
            <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', display: 'block', fontWeight: 'normal' }}>
              Active Merkle Root (Poseidon Depth-8)
            </span>
          </span>
          <span className="badge badge-primary">On-Chain Verified</span>
        </div>
        <div className="mono-code">
          {loadingRoot ? 'Fetching registry root...' : activeRoot || 'Unavailable'}
        </div>
      </div>

      {grantSuccess ? (
        <AlertBanner variant="success" title="Emergency Access Granted" role="status">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', margin: '6px 0' }}>
            <span className="badge badge-danger-solid">
              Emergency · expires {new Date(grantSuccess.expires_at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
            </span>
            <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
              Grant: {grantSuccess.grant_minutes || 60} minutes
            </span>
            {typeof grantSuccess.records_granted === 'number' && (
              <span className="badge badge-primary">
                {grantSuccess.records_granted} Record{grantSuccess.records_granted === 1 ? '' : 's'} Unlocked
              </span>
            )}
          </div>
          {grantSuccess.patient_id && (
            <div className="pipeline-panel" style={{ margin: '10px 0', padding: '10px 12px', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px', fontSize: 'var(--text-xs)' }}>
              <div><strong>Patient:</strong> {grantSuccess.patient_name} ({grantSuccess.patient_email})</div>
              <div><strong>Blood Group:</strong> {grantSuccess.blood_group || 'Not listed'}</div>
              <div><strong>Allergies:</strong> {grantSuccess.known_allergies || 'None recorded'}</div>
              <div><strong>Emergency Contact:</strong> {grantSuccess.emergency_contact_name || 'N/A'} {grantSuccess.emergency_contact_phone ? `(${grantSuccess.emergency_contact_phone})` : ''}</div>
            </div>
          )}
          <p style={{ margin: 0, fontWeight: 500 }}>
            {grantSuccess.disclaimer || `Emergency break-glass access granted for ${grantSuccess.grant_minutes || 60} minutes. Logged permanently on-chain.`}
          </p>
        </AlertBanner>
      ) : (
        <>
          <div>
            <TabNav tabs={scopeModes} activeTab={scope} onChange={handleScopeChange} className="compact-tabs" />
          </div>

          {scope === 'patient' ? (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label htmlFor="break-glass-patient-identifier" className="form-label">
                Patient Email, Patient ID, or Record ID
              </label>
              <input
                id="break-glass-patient-identifier"
                type="text"
                className="form-input font-mono"
                value={patientIdentifier}
                onChange={(e) => setPatientIdentifier(e.target.value)}
                placeholder="jane.patient@demo.medchain or patient/record UUID"
              />
              <p className="form-hint" style={{ marginTop: '4px', marginBottom: 0 }}>
                Unlocks all encrypted medical records and emergency contact details for this patient.
              </p>
            </div>
          ) : (
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label htmlFor="break-glass-record-id" className="form-label">
                Target Record ID (UUID v4)
              </label>
              <input
                id="break-glass-record-id"
                type="text"
                className="form-input font-mono"
                value={recordId}
                onChange={(e) => setRecordId(e.target.value)}
                placeholder="3f2b8c1e-9a4d-4e7b-8c21-5d6f7a8b9c0d"
              />
            </div>
          )}

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label htmlFor="break-glass-reason" className="form-label">
              Clinical Emergency Reason (Required)
            </label>
            <select
              id="break-glass-reason"
              className="form-input"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            >
              <option value="Acute Trauma Resuscitation">Acute Trauma Resuscitation</option>
              <option value="Cardiac Arrest Protocol">Cardiac Arrest Protocol</option>
              <option value="Unconscious Patient Triage">Unconscious Patient Triage</option>
              <option value="Emergency Surgical Exploration">Emergency Surgical Exploration</option>
              <option value="Anaphylactic Shock Management">Anaphylactic Shock Management</option>
            </select>
          </div>

          <div>
            <TabNav tabs={proofModes} activeTab={inputMode} onChange={setInputMode} className="compact-tabs" />

            {inputMode === 'generate' ? (
              <div className="pipeline-panel" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label htmlFor="credential-select" className="form-label">
                    Authorized Emergency Doctor (Demo Identity)
                  </label>
                  <select
                    id="credential-select"
                    className="form-input"
                    value={selectedCredIdx}
                    onChange={(e) => setSelectedCredIdx(parseInt(e.target.value, 10))}
                  >
                    <option value={0}>Dr. Sarah Chen (Chief of Trauma Medicine)</option>
                    <option value={1}>Dr. Marcus Vance (Emergency Room Attending)</option>
                    <option value={2}>Dr. Elena Rostova (Critical Care & Resuscitation)</option>
                    <option value={3}>Dr. Liam O'Connor (Emergency Trauma Surgeon)</option>
                  </select>
                </div>

                <div className="workspace-header">
                  <button
                    type="button"
                    onClick={handleGenerateProof}
                    disabled={isProving}
                    aria-busy={isProving}
                    className="btn btn-secondary btn-sm"
                  >
                    <Cpu size={16} aria-hidden="true" />
                    <span>{isProving ? 'Generating Proof...' : 'Generate Security Proof'}</span>
                  </button>

                  {proofData && (
                    <span className="badge badge-success">
                      <CheckCircle2 size={14} aria-hidden="true" />
                      <span>Proof Ready</span>
                    </span>
                  )}
                </div>

                {isProving && (
                  <AlertBanner variant="info" role="status">
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <Cpu size={14} className="spin" aria-hidden="true" />
                      <span>{provingStep}</span>
                    </div>
                  </AlertBanner>
                )}
              </div>
            ) : (
              <div className="form-group" style={{ marginBottom: 0 }}>
                <label htmlFor="pasted-proof-json" className="form-label">
                  Manual Proof JSON (Optional - from terminal `node zkp/scripts/prove.js`)
                </label>
                <p className="form-hint" style={{ marginTop: '2px', marginBottom: '8px' }}>
                  For automated or terminal verification only. Use the "Automatic" tab above to generate and verify your proof instantly with one click.
                </p>
                <textarea
                  id="pasted-proof-json"
                  rows={6}
                  className="form-input font-mono"
                  value={pastedJson}
                  onChange={(e) => setPastedJson(e.target.value)}
                  placeholder='{ "proof": { ... }, "publicSignals": [ ... ] }'
                />
              </div>
            )}
          </div>

          {errorMsg && (
            <AlertBanner variant="danger">
              {errorMsg}
            </AlertBanner>
          )}
        </>
      )}
    </Modal>
  );
}
