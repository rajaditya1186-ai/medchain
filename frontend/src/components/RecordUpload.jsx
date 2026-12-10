import React, { useState, useRef } from 'react';
import {
  UploadCloud,
  FileCheck,
  Lock,
  CheckCircle2,
  Clock
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { MAX_PLAINTEXT_BYTES } from '../config/constants';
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
import { storeRecordKey, removeRecordKey } from '../utils/keyVault';
import { formatBytes } from '../utils/formatters';
import { AlertBanner } from './ui';

export default function RecordUpload({ onUploadSuccess, onError }) {
  const { user } = useAuth();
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

  const ALLOWED_EXTENSIONS = ['pdf', 'png', 'jpg', 'jpeg', 'jfif', 'jpe'];
  const ALLOWED_MIME_ALIASES = ['application/pdf', 'image/png', 'image/x-png', 'image/jpeg', 'image/jpg', 'image/pjpeg'];

  const handleFile = (file) => {
    if (!file) return;
    setErrorMsg(null);

    if (file.size > MAX_PLAINTEXT_BYTES) {
      const err = `File size (${formatBytes(file.size)}) exceeds the maximum allowed limit of 10 MiB.`;
      setErrorMsg(err);
      if (onError) onError(err);
      return;
    }

    const cleanName = (file.name || '').trim();
    const dotIndex = cleanName.lastIndexOf('.');
    const ext = dotIndex > 0 ? cleanName.slice(dotIndex + 1).toLowerCase() : '';
    const rawMime = (file.type || '').split(';')[0].trim().toLowerCase();
    const extAllowed = ext ? ALLOWED_EXTENSIONS.includes(ext) : false;
    const mimeAllowed = rawMime ? ALLOWED_MIME_ALIASES.includes(rawMime) : false;

    if ((ext && !extAllowed) || (!ext && !mimeAllowed)) {
      const label = ext ? `'.${ext}'` : `'${rawMime || 'unknown'}'`;
      const err = `Unsupported format ${label}. Only PDF, PNG, and JPEG documents are permitted.`;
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
    let recordId = null;
    let keyStored = false;
    let uploadAttempted = false;

    try {
      const t0 = performance.now();

      let declaredMime = (fileObj.type || '').split(';')[0].trim().toLowerCase();
      if (!declaredMime || declaredMime === 'application/octet-stream') {
        const cleanName = (fileObj.name || '').trim();
        const dotIndex = cleanName.lastIndexOf('.');
        const ext = dotIndex > 0 ? cleanName.slice(dotIndex + 1).toLowerCase() : '';
        if (ext === 'pdf') declaredMime = 'application/pdf';
        else if (ext === 'png') declaredMime = 'image/png';
        else declaredMime = 'image/jpeg';
      }

      const verifiedMime = validateMagicBytes(fileBytes, declaredMime);
      if (verifiedMime === 'application/pdf') {
        scanPdfForActiveContent(fileBytes);
      }
      timings[1] = Math.round(performance.now() - t0);
      setStepTimings({ ...timings });

      setCurrentStep(2);
      const t1 = performance.now();
      recordId = window.crypto.randomUUID();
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
      await storeRecordKey(recordId, aesKey, user?.id ?? null);
      keyStored = true;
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
          } else if (typeof onError === 'function') {
            onError('Emergency envelope skipped: ETA public key unavailable; emergency break-glass will be unavailable for this record.');
          }
        } catch {
          if (typeof onError === 'function') {
            onError('Emergency envelope skipped: unable to fetch ETA public key; emergency break-glass will be unavailable for this record.');
          }
        }
      }

      uploadAttempted = true;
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
      // A network failure or 5xx after the request was sent may mean the server already
      // stored the record; deleting the only copy of its key would make it undecryptable.
      const mayHaveCommitted = uploadAttempted && (!err.status || err.status >= 500);
      if (keyStored && recordId && !mayHaveCommitted) {
        try {
          await removeRecordKey(recordId);
        } catch (cleanupErr) {
        }
      }
      let msg = err.response?.data?.detail || err.message || 'Upload pipeline failed';
      if (keyStored && mayHaveCommitted) {
        msg += ' The record key was kept in your local vault in case the server stored the record; refresh your records to check.';
      }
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
          <UploadCloud size={20} color="var(--primary)" aria-hidden="true" />
          <span>Upload &amp; Client-Side Encrypt Health Record</span>
        </div>
        <span className="badge badge-teal">AES-256-GCM Zero Plaintext</span>
      </div>

      {errorMsg && (
        <AlertBanner variant="danger" className="mb-16" style={{ marginBottom: '16px' }}>
          {errorMsg}
        </AlertBanner>
      )}

      {!selectedFile ? (
        <div
          className={`upload-dropzone ${dragOver ? 'drag-over' : ''}`}
          role="button"
          tabIndex={0}
          aria-label="Choose a clinical file or drag and drop"
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
        >
          <input
            type="file"
            ref={fileInputRef}
            onChange={(e) => handleFile(e.target.files?.[0])}
            accept=".pdf,.png,.jpg,.jpeg,.jfif,.jpe,application/pdf,image/png,image/jpeg"
            style={{ display: 'none' }}
          />
          <div className="icon-badge icon-badge-teal" style={{ margin: '0 auto 14px auto' }} aria-hidden="true">
            <Lock size={22} />
          </div>
          <div style={{ fontFamily: 'var(--font-heading)', fontWeight: 700, fontSize: '1.05rem', color: 'var(--text)', marginBottom: '4px' }}>
            Choose a clinical file or drag and drop
          </div>
          <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginBottom: '16px' }}>
            Supported formats: PDF, PNG, JPEG · Maximum size: 10 MiB
          </div>
          <div className="action-row" style={{ justifyContent: 'center' }}>
            <span className="badge badge-neutral">PDF with Active-Content Scan</span>
            <span className="badge badge-neutral">PNG / JPEG</span>
            <span className="badge badge-teal">Client Web Crypto</span>
          </div>
        </div>
      ) : (
        <div className="pipeline-panel">
          <div className="workspace-header" style={{ marginBottom: '16px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
              <div className="icon-badge icon-badge-teal" aria-hidden="true">
                <FileCheck size={22} />
              </div>
              <div>
                <div style={{ fontWeight: 700, color: 'var(--text)', fontSize: '0.9375rem', overflowWrap: 'anywhere' }}>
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
              <div className="action-row">
                <button type="button" className="btn btn-secondary" onClick={cancelSelection}>
                  Remove
                </button>
                <button type="button" className="btn btn-primary" onClick={startUploadPipeline}>
                  <Lock size={16} aria-hidden="true" />
                  <span>Encrypt &amp; Upload</span>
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
                      className={`pipeline-step ${isCurrent ? 'current' : ''}`}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                        {isDone ? (
                          <CheckCircle2 size={18} color="var(--success)" aria-hidden="true" />
                        ) : isCurrent ? (
                          <div className="spinner-inline" style={{ width: '16px', height: '16px', borderTopColor: 'var(--primary)' }} aria-hidden="true" />
                        ) : (
                          <Clock size={18} color="var(--text-light)" aria-hidden="true" />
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
                        <span className="tabular-nums" style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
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
