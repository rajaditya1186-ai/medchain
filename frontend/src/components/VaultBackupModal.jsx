import React, { useState } from 'react';
import { X, KeyRound, Download, Upload, AlertCircle, CheckCircle2, Shield, Lock, Trash2 } from 'lucide-react';
import { exportVaultBackup, restoreVaultBackup } from '../utils/vaultBackup';
import { clearKeyVault } from '../utils/keyVault';

export default function VaultBackupModal({ isOpen, onClose, onVaultUpdated }) {
  const [tab, setTab] = useState('export');
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoreFile, setRestoreFile] = useState(null);
  const [restoreFileContent, setRestoreFileContent] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);

  if (!isOpen) return null;

  const handleTabChange = (newTab) => {
    setTab(newTab);
    setError(null);
    setSuccess(null);
  };

  const handleExport = async (e) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (exportPassphrase.length < 8) {
      setError('Passphrase must be at least 8 characters long.');
      return;
    }

    if (exportPassphrase !== confirmPassphrase) {
      setError('Passphrases do not match.');
      return;
    }

    setLoading(true);
    try {
      const backupPackage = await exportVaultBackup(exportPassphrase);
      const jsonStr = JSON.stringify(backupPackage, null, 2);
      const blob = new Blob([jsonStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `medchain-vault-${new Date().toISOString().slice(0, 10)}.medchain-vault.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setSuccess(`Exported vault backup containing ${backupPackage.key_count} record key(s).`);
      setExportPassphrase('');
      setConfirmPassphrase('');
    } catch (err) {
      setError(err.message || 'Failed to export vault backup.');
    } finally {
      setLoading(false);
    }
  };

  const handleFileChange = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setRestoreFile(file);
    const reader = new FileReader();
    reader.onload = (event) => {
      setRestoreFileContent(event.target.result);
    };
    reader.readAsText(file);
  };

  const handleRestore = async (e) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (!restoreFileContent) {
      setError('Please select a valid .medchain-vault.json file.');
      return;
    }

    if (!restorePassphrase) {
      setError('Please enter the vault backup passphrase.');
      return;
    }

    setLoading(true);
    try {
      const result = await restoreVaultBackup(restoreFileContent, restorePassphrase);
      setSuccess(`Successfully restored ${result.restoredCount} record key(s) into browser vault.`);
      setRestorePassphrase('');
      setRestoreFile(null);
      setRestoreFileContent('');
      if (onVaultUpdated) onVaultUpdated();
    } catch (err) {
      setError(err.message || 'Decryption failed: Incorrect passphrase or tampered vault backup.');
    } finally {
      setLoading(false);
    }
  };

  const handleClearVault = async () => {
    if (!window.confirm('Are you sure you want to completely erase all keys in your browser key vault?')) {
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await clearKeyVault();
      setSuccess('Browser Key Vault was successfully cleared (0 keys).');
      if (onVaultUpdated) onVaultUpdated();
    } catch (err) {
      setError(err.message || 'Failed to clear key vault.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-labelledby="vault-modal-title">
      <div className="modal-card" style={{ maxWidth: '540px' }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div className="icon-badge icon-badge-teal">
              <KeyRound size={20} />
            </div>
            <div>
              <h2 id="vault-modal-title" style={{ fontSize: '1.125rem', fontWeight: 600, margin: 0, color: 'var(--text)' }}>
                Client-Side Key Vault Management
              </h2>
              <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--text-muted)' }}>
                PBKDF2-SHA-256 (310,000 iters) + AES-256-GCM
              </p>
            </div>
          </div>
          <button className="btn-icon" onClick={onClose} aria-label="Close dialog">
            <X size={18} />
          </button>
        </div>

        <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', padding: '0 24px' }}>
          <button
            onClick={() => handleTabChange('export')}
            style={{
              padding: '12px 16px',
              background: 'none',
              border: 'none',
              borderBottom: tab === 'export' ? '2px solid var(--primary)' : '2px solid transparent',
              color: tab === 'export' ? 'var(--primary)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.875rem',
              cursor: 'pointer'
            }}
          >
            Export Backup (.medchain-vault.json)
          </button>
          <button
            onClick={() => handleTabChange('restore')}
            style={{
              padding: '12px 16px',
              background: 'none',
              border: 'none',
              borderBottom: tab === 'restore' ? '2px solid var(--primary)' : '2px solid transparent',
              color: tab === 'restore' ? 'var(--primary)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.875rem',
              cursor: 'pointer'
            }}
          >
            Restore Vault
          </button>
          <button
            onClick={() => handleTabChange('clear')}
            style={{
              padding: '12px 16px',
              background: 'none',
              border: 'none',
              borderBottom: tab === 'clear' ? '2px solid var(--danger, #EF4444)' : '2px solid transparent',
              color: tab === 'clear' ? 'var(--danger-text, #DC2626)' : 'var(--text-muted)',
              fontWeight: 600,
              fontSize: '0.875rem',
              cursor: 'pointer'
            }}
          >
            Reset / Clear Vault
          </button>
        </div>

        <div className="modal-body" style={{ padding: '20px 24px' }}>
          {error && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '10px 14px', borderRadius: '8px', background: 'rgba(220, 38, 38, 0.08)', color: 'var(--danger-text)', marginBottom: '16px', fontSize: '0.875rem' }}>
              <AlertCircle size={16} />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '10px 14px', borderRadius: '8px', background: 'rgba(22, 163, 74, 0.08)', color: 'var(--success-text)', marginBottom: '16px', fontSize: '0.875rem' }}>
              <CheckCircle2 size={16} />
              <span>{success}</span>
            </div>
          )}

          {tab === 'export' ? (
            <form key="export-vault-form" onSubmit={handleExport}>
              <div style={{ padding: '12px 14px', background: 'var(--surface-muted)', borderRadius: '8px', marginBottom: '16px', fontSize: '0.8125rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                <Shield size={16} style={{ display: 'inline', verticalAlign: 'text-bottom', marginRight: '6px', color: 'var(--primary)' }} />
                Your encryption keys are derived with a 256-bit key using PBKDF2 (310,000 iterations). If you lose this passphrase, your backed-up medical records cannot be decrypted.
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '0.8125rem', fontWeight: 500, color: 'var(--text)', marginBottom: '6px' }}>
                  Encryption Passphrase (min 8 chars)
                </label>
                <input
                  type="password"
                  className="input-field"
                  value={exportPassphrase}
                  onChange={(e) => setExportPassphrase(e.target.value)}
                  placeholder="Enter strong backup passphrase"
                  required
                />
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '0.8125rem', fontWeight: 500, color: 'var(--text)', marginBottom: '6px' }}>
                  Confirm Passphrase
                </label>
                <input
                  type="password"
                  className="input-field"
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  placeholder="Repeat passphrase"
                  required
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button type="button" className="btn btn-secondary" onClick={onClose}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={loading} aria-busy={loading}>
                  <Download size={16} />
                  <span>{loading ? 'Deriving Key...' : 'Export .medchain-vault.json'}</span>
                </button>
              </div>
            </form>
          ) : (
            <form key="restore-vault-form" onSubmit={handleRestore}>
              <div style={{ padding: '12px 14px', background: 'var(--surface-muted)', borderRadius: '8px', marginBottom: '16px', fontSize: '0.8125rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                <Lock size={16} style={{ display: 'inline', verticalAlign: 'text-bottom', marginRight: '6px', color: 'var(--teal)' }} />
                Select your exported <code style={{ fontFamily: 'var(--font-mono)' }}>.medchain-vault.json</code> backup file and provide the original passphrase used during export.
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '0.8125rem', fontWeight: 500, color: 'var(--text)', marginBottom: '6px' }}>
                  Select Backup File (.medchain-vault.json)
                </label>
                <input
                  type="file"
                  accept=".json,.medchain-vault.json"
                  onChange={handleFileChange}
                  style={{ display: 'block', width: '100%', fontSize: '0.875rem' }}
                  required
                />
              </div>

              <div style={{ marginBottom: '20px' }}>
                <label style={{ display: 'block', fontSize: '0.8125rem', fontWeight: 500, color: 'var(--text)', marginBottom: '6px' }}>
                  Backup Passphrase
                </label>
                <input
                  type="password"
                  className="input-field"
                  value={restorePassphrase}
                  onChange={(e) => setRestorePassphrase(e.target.value)}
                  placeholder="Enter vault passphrase"
                  required
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button type="button" className="btn btn-secondary" onClick={onClose}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={loading} aria-busy={loading}>
                  <Upload size={16} />
                  <span>{loading ? 'Decrypting Vault...' : 'Restore Keys to Browser'}</span>
                </button>
              </div>
            </form>
          )}

          {tab === 'clear' && (
            <div style={{ padding: '8px 0' }}>
              <div style={{ padding: '14px 16px', background: 'rgba(239, 68, 68, 0.08)', border: '1px solid rgba(239, 68, 68, 0.25)', borderRadius: '8px', color: 'var(--danger-text, #B91C1C)', fontSize: '0.875rem', lineHeight: 1.5, marginBottom: '20px' }}>
                <AlertCircle size={18} style={{ display: 'inline', verticalAlign: 'text-bottom', marginRight: '6px' }} />
                <strong>Permanent Local Action:</strong> Clearing the key vault will delete all AES-256 keys stored in this browser's IndexedDB (<code style={{ fontFamily: 'var(--font-mono)' }}>medchain_vault</code>). If your files are still in the cloud and you have not exported a backup, they will become permanently unreadable.
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button type="button" className="btn btn-secondary" onClick={onClose}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ color: 'var(--danger-text, #DC2626)', borderColor: 'rgba(239, 68, 68, 0.4)', fontWeight: 600 }}
                  onClick={handleClearVault}
                  disabled={loading}
                >
                  <Trash2 size={16} />
                  <span>Clear All Stored Keys Now</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
