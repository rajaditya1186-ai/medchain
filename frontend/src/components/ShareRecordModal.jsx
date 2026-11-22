import React, { useState, useEffect } from 'react';
import { X, QrCode, Copy, Check, ShieldCheck, FileText } from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';

export default function ShareRecordModal({ isOpen, onClose, record }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || !record) return null;

  const recordId = record.record_id || record.id || '';

  const handleCopyId = () => {
    if (!recordId) return;
    navigator.clipboard.writeText(recordId);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 60,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: 'rgba(15, 23, 42, 0.65)',
        backdropFilter: 'blur(4px)',
        padding: '16px'
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-modal-title"
    >
      <div
        style={{
          width: '100%',
          maxWidth: '460px',
          backgroundColor: 'var(--surface, #FFFFFF)',
          borderRadius: '16px',
          boxShadow: 'var(--shadow-lg, 0 16px 32px rgba(15, 23, 42, 0.14))',
          border: '1px solid var(--border, #E2E8F0)',
          overflow: 'hidden',
          display: 'flex',
          flexDirection: 'column'
        }}
      >
        <div
          style={{
            padding: '20px 24px',
            borderBottom: '1px solid var(--border, #E2E8F0)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            background: 'var(--canvas, #F8FAFC)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div
              style={{
                width: '36px',
                height: '36px',
                borderRadius: '8px',
                background: 'rgba(37, 99, 235, 0.1)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--primary, #2563EB)'
              }}
            >
              <QrCode size={20} />
            </div>
            <div>
              <h2
                id="share-modal-title"
                style={{
                  margin: 0,
                  fontSize: '1.125rem',
                  fontWeight: 600,
                  color: 'var(--primary-navy, #1E3A8A)'
                }}
              >
                Share Record ID
              </h2>
              <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
                Frictionless doctor access request QR
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            style={{
              background: 'transparent',
              border: 'none',
              color: 'var(--text-muted, #475569)',
              cursor: 'pointer',
              padding: '6px',
              borderRadius: '6px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center'
            }}
            aria-label="Close modal"
          >
            <X size={20} />
          </button>
        </div>

        <div style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '20px', alignItems: 'center' }}>
          <div
            style={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              gap: '10px',
              padding: '10px 14px',
              borderRadius: '8px',
              background: 'var(--canvas, #F8FAFC)',
              border: '1px solid var(--border, #E2E8F0)'
            }}
          >
            <FileText size={18} style={{ color: 'var(--primary, #2563EB)', flexShrink: 0 }} />
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--text, #0F172A)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {record.filename || 'Clinical Record'}
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted, #475569)' }}>
                {record.file_type || 'application/pdf'} · {record.file_size ? `${(record.file_size / 1024).toFixed(1)} KB` : 'Encrypted'}
              </div>
            </div>
          </div>

          <div
            style={{
              padding: '16px',
              background: '#FFFFFF',
              borderRadius: '12px',
              border: '1px solid var(--border, #E2E8F0)',
              boxShadow: 'var(--shadow-sm, 0 1px 2px rgba(15, 23, 42, 0.05))',
              display: 'flex',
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

          <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <label style={{ fontSize: '0.8125rem', fontWeight: 600, color: 'var(--text-muted, #475569)' }}>
              Record ID (Canonical UUID v4)
            </label>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                padding: '8px 12px',
                borderRadius: '8px',
                border: '1px solid var(--border, #E2E8F0)',
                background: 'var(--canvas, #F8FAFC)'
              }}
            >
              <code
                style={{
                  flex: 1,
                  fontFamily: 'monospace',
                  fontSize: '0.8125rem',
                  color: 'var(--text, #0F172A)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap'
                }}
              >
                {recordId}
              </code>
              <button
                onClick={handleCopyId}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px',
                  padding: '6px 12px',
                  borderRadius: '6px',
                  border: '1px solid var(--border, #E2E8F0)',
                  background: copied ? 'rgba(22, 163, 74, 0.1)' : '#FFFFFF',
                  color: copied ? 'var(--success-text, #15803D)' : 'var(--text, #0F172A)',
                  cursor: 'pointer',
                  fontSize: '0.75rem',
                  fontWeight: 600
                }}
              >
                {copied ? <Check size={14} /> : <Copy size={14} />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>

          <div
            style={{
              width: '100%',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '10px',
              padding: '12px',
              borderRadius: '8px',
              background: 'rgba(13, 148, 136, 0.08)',
              border: '1px solid rgba(13, 148, 136, 0.25)',
              fontSize: '0.8125rem',
              color: 'var(--teal-text, #0F766E)',
              lineHeight: 1.45
            }}
          >
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong>Privacy Guaranteed:</strong> This QR code and chip contain strictly the pseudonymous <code>record_id</code>. Zero Personal Health Information (PHI), filenames, or decryption keys are exposed.
            </div>
          </div>
        </div>

        <div
          style={{
            padding: '16px 24px',
            borderTop: '1px solid var(--border, #E2E8F0)',
            display: 'flex',
            justifyContent: 'flex-end',
            background: 'var(--canvas, #F8FAFC)'
          }}
        >
          <button
            onClick={onClose}
            style={{
              padding: '8px 18px',
              borderRadius: '8px',
              border: '1px solid var(--border, #E2E8F0)',
              background: '#FFFFFF',
              color: 'var(--text, #0F172A)',
              cursor: 'pointer',
              fontWeight: 500,
              fontSize: '0.875rem'
            }}
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
