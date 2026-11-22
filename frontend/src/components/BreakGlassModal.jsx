import React, { useState, useEffect } from 'react';
import { 
  AlertTriangle, 
  Siren, 
  CheckCircle2, 
  X, 
  Lock, 
  Clock, 
  ShieldAlert, 
  Code2, 
  Cpu, 
  FileCheck 
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useAuth } from '../context/AuthContext';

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
  defaultRecordId = ''
}) {
  const { user } = useAuth();
  const [recordId, setRecordId] = useState(defaultRecordId);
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
      setRecordId(defaultRecordId || '');
      setErrorMsg(null);
      setGrantSuccess(null);
      setProofData(null);
      fetchMerkleRoot();
    }
  }, [isOpen, defaultRecordId]);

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

  const handleGenerateProof = async () => {
    setErrorMsg(null);
    if (!recordId.trim()) {
      setErrorMsg('Please specify a valid Target Record ID.');
      return;
    }
    if (!reason.trim()) {
      setErrorMsg('Clinical emergency justification is mandatory.');
      return;
    }

    setIsProving(true);
    setProvingStep('Loading Poseidon emergency Merkle tree parameters...');

    try {
      const treeRes = await fetch('/zkp/merkle_tree.json');
      if (!treeRes.ok) {
        throw new Error('Failed to load /zkp/merkle_tree.json from public directory.');
      }
      const treeData = await treeRes.json();
      const cred = (treeData.credentials && treeData.credentials[selectedCredIdx]) || treeData.credentials[0];
      if (!cred) {
        throw new Error('Selected emergency credential index not found in tree.');
      }

      setProvingStep('Deriving SHA-256 field bindings for record and doctor ID...');
      const doctorId = user?.id || user?.user_id || 'doctor-emergency';
      const recordIdHash = await computeFieldHashBrowser(recordId.trim());
      const doctorIdHash = await computeFieldHashBrowser(doctorId);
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

      setProvingStep('Computing Groth16 witness and proof via snarkjs...');
      if (!window.snarkjs || !window.snarkjs.groth16) {
        throw new Error('snarkjs is not initialized. Please paste proof JSON from CLI script.');
      }

      const { proof, publicSignals } = await window.snarkjs.groth16.fullProve(
        circuitInput,
        '/zkp/emergency_triage.wasm',
        '/zkp/emergency_triage_final.zkey'
      );

      setProofData({
        proof,
        publicSignals,
        record_id: recordId.trim(),
        doctor_id: doctorId,
        issued_at: nowEpoch,
        nullifier: publicSignals[0]
      });
      setProvingStep('Groth16 Zero-Knowledge proof generated successfully.');
    } catch (err) {
      const msg = err.message || 'Proof computation failed.';
      setErrorMsg(msg);
    } finally {
      setIsProving(false);
    }
  };

  const handleVerifyAndRequestGrant = async () => {
    setErrorMsg(null);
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
        setErrorMsg('Please click "Generate Merkle-ZKP Proof" first or switch to paste mode.');
        return;
      }
      proofPayload = {
        proof: proofData.proof,
        public_signals: proofData.publicSignals
      };
    }

    setIsSubmitting(true);
    try {
      const res = await apiClient.post('/zkp/emergency-access', {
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

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="break-glass-title"
      style={{
        position: 'fixed',
        inset: 0,
        backgroundColor: 'rgba(15, 23, 42, 0.75)',
        backdropFilter: 'blur(4px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 1050,
        padding: '16px'
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape') onClose();
      }}
    >
      <div
        className="card"
        style={{
          width: '100%',
          maxWidth: '680px',
          maxHeight: '90vh',
          overflowY: 'auto',
          borderRadius: '12px',
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.35)',
          border: '1px solid var(--danger-border, #FECACA)',
          background: 'var(--surface, #FFFFFF)',
          padding: 0
        }}
      >
        <div
          style={{
            background: 'var(--danger-bg, #FEF2F2)',
            borderBottom: '1px solid var(--danger-border, #FECACA)',
            padding: '20px 24px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            borderTopLeftRadius: '12px',
            borderTopRightRadius: '12px'
          }}
        >
          <div style={{ display: 'flex', gap: '14px', alignItems: 'flex-start' }}>
            <div
              style={{
                width: '44px',
                height: '44px',
                borderRadius: '10px',
                background: 'rgba(220, 38, 38, 0.15)',
                color: 'var(--danger-text, #B91C1C)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0
              }}
            >
              <Siren size={24} />
            </div>
            <div>
              <h2
                id="break-glass-title"
                style={{
                  fontSize: '1.25rem',
                  fontWeight: 700,
                  color: 'var(--danger-text, #B91C1C)',
                  margin: 0,
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px'
                }}
              >
                Emergency Break-Glass Access
              </h2>
              <p
                style={{
                  fontSize: '0.875rem',
                  color: 'var(--text-muted, #475569)',
                  margin: '4px 0 0 0',
                  lineHeight: 1.4
                }}
              >
                Emergency access is logged permanently on-chain and expires in 60 minutes.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close emergency dialog"
            style={{
              border: 'none',
              background: 'transparent',
              color: 'var(--text-muted, #64748B)',
              cursor: 'pointer',
              padding: '4px',
              borderRadius: '6px'
            }}
          >
            <X size={20} />
          </button>
        </div>

        <div style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <div
            style={{
              padding: '12px 16px',
              borderRadius: '8px',
              background: 'var(--slate-50, #F8FAFC)',
              border: '1px solid var(--border, #E2E8F0)',
              display: 'flex',
              flexDirection: 'column',
              gap: '6px'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.75rem', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-muted, #64748B)', letterSpacing: '0.05em' }}>
                Active Merkle Root (Poseidon Depth-8)
              </span>
              <span className="badge badge-blue">On-Chain Verified</span>
            </div>
            <div
              style={{
                fontFamily: 'monospace',
                fontSize: '0.8125rem',
                color: 'var(--text, #0F172A)',
                wordBreak: 'break-all',
                background: '#FFFFFF',
                padding: '6px 10px',
                borderRadius: '6px',
                border: '1px solid var(--border, #E2E8F0)'
              }}
            >
              {loadingRoot ? 'Fetching root from /zkp/merkle-root...' : activeRoot || 'Unavailable'}
            </div>
          </div>

          {grantSuccess ? (
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: '16px',
                padding: '20px',
                borderRadius: '10px',
                background: 'rgba(34, 197, 94, 0.08)',
                border: '1px solid rgba(34, 197, 94, 0.3)'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <CheckCircle2 size={24} color="#15803D" />
                <div>
                  <h3 style={{ margin: 0, fontSize: '1.0625rem', fontWeight: 700, color: '#15803D' }}>
                    Emergency Access Granted
                  </h3>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '4px' }}>
                    <span
                      style={{
                        padding: '2px 8px',
                        borderRadius: '9999px',
                        background: '#DC2626',
                        color: '#FFFFFF',
                        fontWeight: 700,
                        fontSize: '0.75rem'
                      }}
                    >
                      Emergency · expires {new Date(grantSuccess.expires_at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </span>
                    <span style={{ fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
                      Grant: 60 minutes
                    </span>
                  </div>
                </div>
              </div>
              <p
                style={{
                  fontSize: '0.875rem',
                  color: 'var(--text, #0F172A)',
                  margin: 0,
                  fontWeight: 500
                }}
              >
                {grantSuccess.disclaimer || 'Emergency break-glass access granted for 60 minutes. Logged permanently on-chain.'}
              </p>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '8px' }}>
                <button
                  type="button"
                  onClick={onClose}
                  className="btn btn-primary"
                  style={{ minWidth: '120px' }}
                >
                  Done
                </button>
              </div>
            </div>
          ) : (
            <>
              <div>
                <label
                  htmlFor="break-glass-record-id"
                  style={{ display: 'block', fontSize: '0.875rem', fontWeight: 600, color: 'var(--text, #0F172A)', marginBottom: '6px' }}
                >
                  Target Record ID (UUID v4)
                </label>
                <input
                  id="break-glass-record-id"
                  type="text"
                  value={recordId}
                  onChange={(e) => setRecordId(e.target.value)}
                  placeholder="3f2b8c1e-9a4d-4e7b-8c21-5d6f7a8b9c0d"
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    borderRadius: '8px',
                    border: '1px solid var(--border, #E2E8F0)',
                    fontFamily: 'monospace',
                    fontSize: '0.875rem'
                  }}
                />
              </div>

              <div>
                <label
                  htmlFor="break-glass-reason"
                  style={{ display: 'block', fontSize: '0.875rem', fontWeight: 600, color: 'var(--text, #0F172A)', marginBottom: '6px' }}
                >
                  Clinical Emergency Justification (Required)
                </label>
                <select
                  id="break-glass-reason"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    borderRadius: '8px',
                    border: '1px solid var(--border, #E2E8F0)',
                    fontSize: '0.875rem',
                    background: '#FFFFFF',
                    color: 'var(--text, #0F172A)'
                  }}
                >
                  <option value="Acute Trauma Resuscitation">Acute Trauma Resuscitation</option>
                  <option value="Cardiac Arrest Protocol">Cardiac Arrest Protocol</option>
                  <option value="Unconscious Patient Triage">Unconscious Patient Triage</option>
                  <option value="Emergency Surgical Exploration">Emergency Surgical Exploration</option>
                  <option value="Anaphylactic Shock Management">Anaphylactic Shock Management</option>
                </select>
              </div>

              <div>
                <div style={{ display: 'flex', gap: '8px', marginBottom: '12px' }}>
                  <button
                    type="button"
                    onClick={() => setInputMode('generate')}
                    style={{
                      padding: '8px 14px',
                      borderRadius: '6px',
                      border: '1px solid',
                      borderColor: inputMode === 'generate' ? 'var(--primary, #2563EB)' : 'var(--border, #E2E8F0)',
                      background: inputMode === 'generate' ? 'rgba(37, 99, 235, 0.08)' : 'transparent',
                      color: inputMode === 'generate' ? 'var(--primary, #2563EB)' : 'var(--text-muted, #475569)',
                      fontWeight: 600,
                      fontSize: '0.8125rem',
                      cursor: 'pointer'
                    }}
                  >
                    In-Browser snarkjs Prover
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('paste')}
                    style={{
                      padding: '8px 14px',
                      borderRadius: '6px',
                      border: '1px solid',
                      borderColor: inputMode === 'paste' ? 'var(--primary, #2563EB)' : 'var(--border, #E2E8F0)',
                      background: inputMode === 'paste' ? 'rgba(37, 99, 235, 0.08)' : 'transparent',
                      color: inputMode === 'paste' ? 'var(--primary, #2563EB)' : 'var(--text-muted, #475569)',
                      fontWeight: 600,
                      fontSize: '0.8125rem',
                      cursor: 'pointer'
                    }}
                  >
                    Paste Proof JSON from CLI
                  </button>
                </div>

                {inputMode === 'generate' ? (
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '12px',
                      padding: '16px',
                      borderRadius: '8px',
                      background: 'var(--slate-50, #F8FAFC)',
                      border: '1px solid var(--border, #E2E8F0)'
                    }}
                  >
                    <div>
                      <label
                        htmlFor="credential-select"
                        style={{ display: 'block', fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text, #0F172A)', marginBottom: '6px' }}
                      >
                        Registered Emergency Clinician Credential Leaf
                      </label>
                      <select
                        id="credential-select"
                        value={selectedCredIdx}
                        onChange={(e) => setSelectedCredIdx(parseInt(e.target.value, 10))}
                        style={{
                          width: '100%',
                          padding: '8px 12px',
                          borderRadius: '6px',
                          border: '1px solid var(--border, #E2E8F0)',
                          fontSize: '0.8125rem',
                          background: '#FFFFFF'
                        }}
                      >
                        <option value={0}>Credential 0: Dr. Sarah Chen (Trauma Chief - Leaf 0)</option>
                        <option value={1}>Credential 1: Dr. Marcus Vance (ER Attending - Leaf 1)</option>
                        <option value={2}>Credential 2: Dr. Elena Rostova (Critical Care - Leaf 2)</option>
                        <option value={3}>Credential 3: Dr. Liam O'Connor (Emergency Surg - Leaf 3)</option>
                      </select>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '6px' }}>
                      <button
                        type="button"
                        onClick={handleGenerateProof}
                        disabled={isProving}
                        className="btn btn-secondary"
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px',
                          fontSize: '0.8125rem',
                          padding: '8px 16px'
                        }}
                      >
                        <Cpu size={16} />
                        <span>{isProving ? 'Proving...' : 'Generate Merkle-ZKP Proof'}</span>
                      </button>

                      {proofData && (
                        <span style={{ fontSize: '0.75rem', color: '#15803D', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '4px' }}>
                          <CheckCircle2 size={14} />
                          Proof Ready
                        </span>
                      )}
                    </div>

                    {isProving && (
                      <div
                        aria-live="polite"
                        style={{
                          fontSize: '0.8125rem',
                          color: 'var(--primary, #2563EB)',
                          fontWeight: 500,
                          padding: '8px 12px',
                          borderRadius: '6px',
                          background: 'rgba(37, 99, 235, 0.08)'
                        }}
                      >
                        {provingStep}
                      </div>
                    )}
                  </div>
                ) : (
                  <div>
                    <label
                      htmlFor="pasted-proof-json"
                      style={{ display: 'block', fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text, #0F172A)', marginBottom: '6px' }}
                    >
                      Pasted Output from `node zkp/scripts/prove.js &lt;record_id&gt; &lt;doctor_id&gt;`
                    </label>
                    <textarea
                      id="pasted-proof-json"
                      rows={6}
                      value={pastedJson}
                      onChange={(e) => setPastedJson(e.target.value)}
                      placeholder='{ "proof": { ... }, "publicSignals": [ ... ] }'
                      style={{
                        width: '100%',
                        padding: '10px 12px',
                        borderRadius: '8px',
                        border: '1px solid var(--border, #E2E8F0)',
                        fontFamily: 'monospace',
                        fontSize: '0.75rem'
                      }}
                    />
                  </div>
                )}
              </div>

              {errorMsg && (
                <div
                  role="alert"
                  style={{
                    padding: '12px 16px',
                    borderRadius: '8px',
                    background: 'var(--danger-bg, #FEF2F2)',
                    border: '1px solid var(--danger-border, #FECACA)',
                    color: 'var(--danger-text, #B91C1C)',
                    fontSize: '0.875rem',
                    fontWeight: 500
                  }}
                >
                  {errorMsg}
                </div>
              )}

              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'flex-end',
                  gap: '12px',
                  borderTop: '1px solid var(--border, #E2E8F0)',
                  paddingTop: '16px'
                }}
              >
                <button
                  type="button"
                  onClick={onClose}
                  disabled={isSubmitting || isProving}
                  className="btn btn-secondary"
                  style={{ minWidth: '90px' }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleVerifyAndRequestGrant}
                  disabled={isSubmitting || isProving}
                  className="btn btn-danger"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                    padding: '10px 20px',
                    fontWeight: 600,
                    background: '#DC2626',
                    color: '#FFFFFF'
                  }}
                >
                  <AlertTriangle size={18} />
                  <span>{isSubmitting ? 'Verifying on Server...' : 'Verify & Request Emergency Grant'}</span>
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
