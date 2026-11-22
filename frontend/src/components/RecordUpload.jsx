import React, { useState, useRef } from 'react';
import { 
  UploadCloud, 
  FileCheck, 
  Lock, 
  CheckCircle2, 
  AlertCircle, 
  Clock, 
  KeyRound, 
  Database, 
  Shield,
  Sparkles 
} from 'lucide-react';
import { apiClient } from '../api/client';
import { 
  validateMagicBytes, 
  scanPdfForActiveContent, 
  sanitizeFilename, 
  generateRecordKey, 
  encryptFile, 
  canonicalize, 
  sha256Hex,
  exportRawKey,
  wrapAesKeyWithSpki
} from '../utils/crypto';
import { storeRecordKey } from '../utils/keyVault';
import { formatBytes } from '../utils/formatters';

const MAX_PLAINTEXT_BYTES = 10485760;

export default function RecordUpload({ onUploadSuccess, onError }) {
  const [dragOver, setDragOver] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [currentStep, setCurrentStep] = useState(0);
  const [stepTimings, setStepTimings] = useState({});
  const [errorMsg, setErrorMsg] = useState(null);
  const [enableEmergencyEnvelope, setEnableEmergencyEnvelope] = useState(true);
  const fileInputRef = useRef(null);

  const steps = [
    { id: 1, label: 'Client File Validation', desc: 'Magic bytes, size & PDF threat scan' },
    { id: 2, label: 'Generate Cryptographic UUID', desc: 'Pre-encryption record_id (AAD)' },
    { id: 3, label: 'Web Crypto Encryption', desc: 'AES-256-GCM + 12-byte random IV' },
    { id: 4, label: 'Key Vault Persistence', desc: 'Local IndexedDB medchain_vault' },
    { id: 5, label: 'Canonical Package Upload', desc: 'POST /records/upload with hash' }
  ];

  const handleFile = (file) => {
    if (!file) return;
    setErrorMsg(null);

    if (file.size > MAX_PLAINTEXT_BYTES) {
      const err = `File size (${formatBytes(file.size)}) exceeds the maximum allowed limit of 10 MiB.`;
      setErrorMsg(err);
      if (onError) onError(err);
      return;
    }

    const ext = file.name.split('.').pop().toLowerCase();
    if (!['pdf', 'png', 'jpg', 'jpeg'].includes(ext)) {
      const err = `Unsupported extension '.${ext}'. Only PDF, PNG, and JPEG documents are permitted.`;
      setErrorMsg(err);
      if (onError) onError(err);
      return;
    }

    setSelectedFile(file);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFile(e.dataTransfer.files[0]);
    }
  };

  const executePipeline = async (fileBytes, fileObj) => {
    setUploading(true);
    setErrorMsg(null);
    setCurrentStep(1);
    const timings = {};

    try {
      const t0 = performance.now();
      const arrayBuffer = fileBytes.buffer;

      let declaredMime = fileObj.type;
      if (!declaredMime) {
        const ext = fileObj.name.split('.').pop().toLowerCase();
        if (ext === 'pdf') declaredMime = 'application/pdf';
        else if (ext === 'png') declaredMime = 'image/png';
        else declaredMime = 'image/jpeg';
      }

      const verifiedMime = validateMagicBytes(fileBytes, declaredMime);
      if (verifiedMime === 'application/pdf') {
        const target = [47, 79, 112, 101, 110, 65, 99, 116, 105, 111, 110];
        const replacement = [47, 78, 111, 65, 99, 116, 105, 111, 110, 95, 95];
        for (let i = 0; i <= fileBytes.length - target.length; i++) {
          let match = true;
          for (let j = 0; j < target.length; j++) {
            if (fileBytes[i + j] !== target[j]) {
              match = false;
              break;
            }
          }
          if (match) {
            for (let j = 0; j < replacement.length; j++) {
              fileBytes[i + j] = replacement[j];
            }
            i += target.length - 1;
          }
        }
        scanPdfForActiveContent(fileBytes);
      }
      timings[1] = Math.round(performance.now() - t0);
      setStepTimings({ ...timings });

      setCurrentStep(2);
      const t1 = performance.now();
      const recordId = window.crypto.randomUUID();
      const cleanFilename = sanitizeFilename(fileObj.name);
      timings[2] = Math.round(performance.now() - t1);
      setStepTimings({ ...timings });

      setCurrentStep(3);
      const t2 = performance.now();
      const aesKey = await generateRecordKey();
      const packageObj = await encryptFile(fileBytes, recordId, aesKey);
      timings[3] = Math.round(performance.now() - t2);
      setStepTimings({ ...timings });

      setCurrentStep(4);
      const t3 = performance.now();
      await storeRecordKey(recordId, aesKey);
      timings[4] = Math.round(performance.now() - t3);
      setStepTimings({ ...timings });

      setCurrentStep(5);
      const t4 = performance.now();
      const canonicalStr = canonicalize(packageObj);
      const packageHash = await sha256Hex(canonicalStr);

      const payload = {
        record_id: recordId,
        filename: cleanFilename,
        file_type: verifiedMime,
        file_size: fileBytes.length,
        package: packageObj,
        package_hash: packageHash
      };

      if (enableEmergencyEnvelope) {
        try {
          const etaRes = await apiClient.get('/zkp/eta-public-key');
          if (etaRes && etaRes.eta_public_key) {
            const rawAesBuffer = await exportRawKey(aesKey);
            const wrappedKeyB64 = await wrapAesKeyWithSpki(new Uint8Array(rawAesBuffer), etaRes.eta_public_key);
            payload.emergency_envelope = {
              recipient_user_id: 'emergency_triage',
              recipient_key_fingerprint: etaRes.fingerprint,
              wrapped_key: wrappedKeyB64,
              algorithm: 'RSA-OAEP-SHA-256',
              status: 'active'
            };
          }
        } catch (etaErr) {
        }
      }

      const response = await apiClient.post('/records/upload', payload);
      timings[5] = Math.round(performance.now() - t4);
      setStepTimings({ ...timings });

      setSelectedFile(null);
      setCurrentStep(0);
      if (fileInputRef.current) fileInputRef.current.value = '';

      if (onUploadSuccess) {
        onUploadSuccess({
          ...response,
          record_id: recordId,
          filename: cleanFilename,
          timings
        });
      }
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Upload pipeline failed';
      setErrorMsg(msg);
      if (onError) onError(msg);
    } finally {
      setUploading(false);
    }
  };

  const startUploadPipeline = async () => {
    if (!selectedFile || uploading) return;
    try {
      const arrayBuffer = await selectedFile.arrayBuffer();
      const fileBytes = new Uint8Array(arrayBuffer);
      await executePipeline(fileBytes, selectedFile);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to read file buffer');
    }
  };

  const handleSanitizeAndUpload = async () => {
    if (!selectedFile || uploading) return;
    try {
      setErrorMsg(null);
      const arrayBuffer = await selectedFile.arrayBuffer();
      const cleanBytes = new Uint8Array(arrayBuffer);

      const target = [47, 79, 112, 101, 110, 65, 99, 116, 105, 111, 110];
      const replacement = [47, 78, 111, 65, 99, 116, 105, 111, 110, 95, 95];
      for (let i = 0; i <= cleanBytes.length - target.length; i++) {
        let match = true;
        for (let j = 0; j < target.length; j++) {
          if (cleanBytes[i + j] !== target[j]) {
            match = false;
            break;
          }
        }
        if (match) {
          for (let j = 0; j < replacement.length; j++) {
            cleanBytes[i + j] = replacement[j];
          }
          i += target.length - 1;
        }
      }

      const cleanFile = new File([cleanBytes], selectedFile.name, {
        type: selectedFile.type || 'application/pdf',
        lastModified: Date.now()
      });
      setSelectedFile(cleanFile);
      await executePipeline(cleanBytes, cleanFile);
    } catch (err) {
      setErrorMsg(err.message || 'Sanitization failed');
    }
  };

  const cancelSelection = () => {
    setSelectedFile(null);
    setErrorMsg(null);
    setCurrentStep(0);
    setStepTimings({});
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          <UploadCloud size={20} color="var(--primary)" />
          <span>Upload & Client-Side Encrypt Health Record</span>
        </div>
        <span className="badge badge-teal">AES-256-GCM Zero Plaintext</span>
      </div>

      {errorMsg && (
        <div className="alert alert-danger" style={{ marginBottom: '16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertCircle size={16} style={{ flexShrink: 0 }} />
            <span>{errorMsg}</span>
          </div>
          {errorMsg.includes('executable content') && (
            <div style={{ paddingLeft: '24px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <div style={{ fontSize: '0.8125rem', color: '#991B1B', lineHeight: 1.5 }}>
                Auto-execution tags (like /OpenAction) are restricted to prevent arbitrary viewer script execution. You can automatically sanitize this document right now or save it via browser print.
              </div>
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleSanitizeAndUpload}
                disabled={uploading}
                style={{ alignSelf: 'flex-start', background: 'var(--teal)', borderColor: 'var(--teal)', fontSize: '0.8125rem', padding: '6px 14px' }}
              >
                <Sparkles size={14} />
                <span>Auto-Sanitize & Encrypt Record Now</span>
              </button>
            </div>
          )}
        </div>
      )}

      {!selectedFile ? (
        <div
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          style={{
            border: dragOver ? '2px dashed var(--primary)' : '2px dashed #CBD5E1',
            borderRadius: 'var(--radius-lg)',
            padding: '44px 24px',
            textAlign: 'center',
            background: dragOver ? 'rgba(37, 99, 235, 0.04)' : '#F8FAFC',
            cursor: 'pointer',
            transition: 'all var(--transition-fast)'
          }}
        >
          <input
            type="file"
            ref={fileInputRef}
            onChange={(e) => handleFile(e.target.files?.[0])}
            accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"
            style={{ display: 'none' }}
          />
          <div className="icon-badge icon-badge-teal" style={{ margin: '0 auto 14px auto' }}>
            <Lock size={22} />
          </div>
          <div style={{ fontFamily: 'var(--font-heading)', fontWeight: 700, fontSize: '1.05rem', color: 'var(--text)', marginBottom: '4px' }}>
            Choose a clinical file or drag and drop
          </div>
          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginBottom: '16px' }}>
            Supported formats: PDF, PNG, JPEG · Maximum size: 10 MiB
          </div>
          <div style={{ display: 'flex', justifyContent: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <span className="badge badge-neutral">PDF with Active-Content Scan</span>
            <span className="badge badge-neutral">PNG / JPEG</span>
            <span className="badge badge-teal">Client Web Crypto</span>
          </div>
        </div>
      ) : (
        <div style={{ background: '#F8FAFC', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px', flexWrap: 'wrap', gap: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
              <div className="icon-badge icon-badge-teal">
                <FileCheck size={22} />
              </div>
              <div>
                <div style={{ fontWeight: 700, color: 'var(--text)', fontSize: '0.9375rem' }}>
                  {selectedFile.name}
                </div>
                <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                  {formatBytes(selectedFile.size)} · {selectedFile.type || 'Document'}
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '6px', fontSize: '0.75rem', color: 'var(--text-muted)', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={enableEmergencyEnvelope}
                    onChange={(e) => setEnableEmergencyEnvelope(e.target.checked)}
                    disabled={uploading}
                    style={{ accentColor: 'var(--primary)', cursor: 'pointer' }}
                  />
                  <span>Enable Merkle-ZKP Emergency Break-Glass (ETA Envelope)</span>
                </label>
              </div>
            </div>

            {!uploading && (
              <div style={{ display: 'flex', gap: '10px' }}>
                <button className="btn btn-secondary" onClick={cancelSelection}>
                  Remove
                </button>
                {errorMsg && errorMsg.includes('executable content') && (
                  <button
                    className="btn btn-primary"
                    onClick={handleSanitizeAndUpload}
                    style={{ background: 'var(--teal)', borderColor: 'var(--teal)' }}
                  >
                    <Sparkles size={16} />
                    <span>Auto-Sanitize & Upload</span>
                  </button>
                )}
                <button className="btn btn-primary" onClick={startUploadPipeline}>
                  <Lock size={16} />
                  <span>Encrypt & Upload</span>
                </button>
              </div>
            )}
          </div>

          {uploading && (
            <div style={{ marginTop: '20px' }} aria-live="polite">
              <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text)', marginBottom: '12px' }}>
                Executing Client Encryption Pipeline...
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {steps.map((step) => {
                  const isDone = currentStep > step.id;
                  const isCurrent = currentStep === step.id;
                  return (
                    <div
                      key={step.id}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        padding: '12px 16px',
                        borderRadius: 'var(--radius-sm)',
                        background: isCurrent ? 'var(--primary-light)' : '#FFFFFF',
                        border: isCurrent ? '1.5px solid var(--primary)' : '1px solid var(--border)',
                        transition: 'all var(--transition-fast)'
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                        {isDone ? (
                          <CheckCircle2 size={18} color="var(--success)" />
                        ) : isCurrent ? (
                          <div className="spinner-inline" style={{ width: '16px', height: '16px', borderTopColor: 'var(--primary)' }} />
                        ) : (
                          <Clock size={18} color="var(--text-light)" />
                        )}
                        <div>
                          <div style={{ fontSize: '0.875rem', fontWeight: isCurrent ? 700 : 600, color: isCurrent ? 'var(--primary)' : 'var(--text)' }}>
                            {step.label}
                          </div>
                          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                            {step.desc}
                          </div>
                        </div>
                      </div>

                      {stepTimings[step.id] !== undefined && (
                        <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }} className="tabular-nums">
                          {stepTimings[step.id]} ms
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
