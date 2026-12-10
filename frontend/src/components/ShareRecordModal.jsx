import React, { useState } from 'react';
import { QrCode, Copy, Check, ShieldCheck, FileText } from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import { Modal, AlertBanner } from './ui';

export default function ShareRecordModal({ isOpen, onClose, record }) {
  const [copied, setCopied] = useState(false);

  if (!isOpen || !record) return null;

  const recordId = record.record_id || record.id || '';

  const handleCopyId = () => {
    if (!recordId) return;
    navigator.clipboard.writeText(recordId);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Share Record ID"
      subtitle="Frictionless doctor access request QR"
      titleId="share-modal-title"
      icon={QrCode}
      iconTone="primary"
      maxWidth="460px"
      closeLabel="Close modal"
      footer={
        <button type="button" onClick={onClose} className="btn btn-secondary">
          Close
        </button>
      }
    >
      <div className="profile-view-tile" style={{ width: '100%' }}>
        <div className="profile-view-value" style={{ minWidth: 0 }}>
          <FileText size={18} color="var(--primary)" style={{ flexShrink: 0 }} aria-hidden="true" />
          <div style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 600, color: 'var(--text)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {record.filename || 'Clinical Record'}
            </div>
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
              {record.file_type || 'application/pdf'} · {record.file_size ? `${(record.file_size / 1024).toFixed(1)} KB` : 'Encrypted'}
            </div>
          </div>
        </div>
      </div>

      <div
        style={{
          alignSelf: 'center',
          padding: '16px',
          background: 'var(--surface)',
          borderRadius: 'var(--radius-md)',
          border: '1px solid var(--border)',
          boxShadow: 'var(--shadow-sm)',
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center'
        }}
      >
        <QRCodeSVG
          value={recordId}
          size={180}
          level="M"
          includeMargin={false}
        />
      </div>

      <div className="form-group" style={{ marginBottom: 0 }}>
        <label htmlFor="share-record-uuid" className="form-label">
          Record ID (Canonical UUID v4)
        </label>
        <div className="profile-view-tile">
          <code id="share-record-uuid" className="font-mono" style={{ flex: 1, fontSize: 'var(--text-sm)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {recordId}
          </code>
          <button
            type="button"
            onClick={handleCopyId}
            className="btn btn-secondary btn-sm"
          >
            {copied ? <Check size={14} color="var(--success-text)" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      <AlertBanner variant="teal" icon={ShieldCheck} role="note">
        <strong>Privacy Guaranteed:</strong> This QR code and chip contain strictly the pseudonymous <code className="font-mono">record_id</code>. Zero Personal Health Information (PHI), filenames, or decryption keys are exposed.
      </AlertBanner>
    </Modal>
  );
}
