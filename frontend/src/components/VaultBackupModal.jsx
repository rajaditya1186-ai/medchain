import React, { useState } from 'react';
import { KeyRound, Download, Upload, Shield, Lock, Trash2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { exportVaultBackup, restoreVaultBackup } from '../utils/vaultBackup';
import { clearKeyVault } from '../utils/keyVault';
import { Modal, TabNav, AlertBanner, ConfirmModal } from './ui';

export default function VaultBackupModal({ isOpen, onClose, onVaultUpdated, ownerId = null, ownedRecordIds = null }) {
  const { user } = useAuth();
  const effectiveOwnerId = ownerId ?? user?.id ?? null;
  const [tab, setTab] = useState('export');
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoreFile, setRestoreFile] = useState(null);
  const [restoreFileContent, setRestoreFileContent] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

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
      const backupPackage = await exportVaultBackup(exportPassphrase, {
        ownerId: effectiveOwnerId,
        ownedRecordIds
      });
      const jsonStr = JSON.stringify(backupPackage, null, 2);
      const blob = new Blob([jsonStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `medchain-vault-${new Date().toISOString().slice(0, 10)}.medchain-vault.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 30000);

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
    const file = e.target.files?.[0];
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
      const result = await restoreVaultBackup(restoreFileContent, restorePassphrase, {
        ownerId: effectiveOwnerId
      });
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

  const handleClearVault = () => {
    setConfirmClearOpen(true);
  };

  const executeClearVault = async () => {
    setLoading(true);
    setError(null);
    setSuccess(null);
    try {
      await clearKeyVault(effectiveOwnerId, ownedRecordIds);
      setSuccess('Browser Key Vault was successfully cleared (0 keys).');
      setConfirmClearOpen(false);
      if (onVaultUpdated) onVaultUpdated();
    } catch (err) {
      setError(err.message || 'Failed to clear key vault.');
    } finally {
      setLoading(false);
    }
  };

  const tabs = [
    { id: 'export', label: 'Export Backup (.medchain-vault.json)' },
    { id: 'restore', label: 'Restore Vault' },
    { id: 'clear', label: 'Reset / Clear Vault' }
  ];

  return (
    <>
      <Modal
        isOpen={isOpen}
        onClose={onClose}
        title="Client-Side Key Vault Management"
        subtitle="PBKDF2-SHA-256 (310,000 iters) + AES-256-GCM"
        titleId="vault-modal-title"
        icon={KeyRound}
        iconTone="teal"
        maxWidth="560px"
        closeLabel="Close dialog"
        closeDisabled={loading || confirmClearOpen}
      >
      <TabNav tabs={tabs} activeTab={tab} onChange={handleTabChange} className="vault-tab-nav" />

      {error && (
        <AlertBanner variant="danger">
          {error}
        </AlertBanner>
      )}

      {success && (
        <AlertBanner variant="success" role="status">
          {success}
        </AlertBanner>
      )}

      {tab === 'export' && (
        <form key="export-vault-form" onSubmit={handleExport}>
          <AlertBanner variant="info" icon={Shield} role="note">
            Your encryption keys are derived with a 256-bit key using PBKDF2 (310,000 iterations). If you lose this passphrase, your backed-up medical records cannot be decrypted.
          </AlertBanner>

          <div className="form-group" style={{ marginTop: '16px' }}>
            <label htmlFor="vault-export-pass" className="form-label">
              Encryption Passphrase (min 8 chars)
            </label>
            <input
              id="vault-export-pass"
              type="password"
              className="input-field"
              value={exportPassphrase}
              onChange={(e) => setExportPassphrase(e.target.value)}
              placeholder="Enter strong backup passphrase"
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="vault-export-confirm" className="form-label">
              Confirm Passphrase
            </label>
            <input
              id="vault-export-confirm"
              type="password"
              className="input-field"
              value={confirmPassphrase}
              onChange={(e) => setConfirmPassphrase(e.target.value)}
              placeholder="Repeat passphrase"
              required
            />
          </div>

          <div className="action-row" style={{ width: '100%' }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading} aria-busy={loading}>
              <Download size={16} aria-hidden="true" />
              <span>{loading ? 'Deriving Key...' : 'Export .medchain-vault.json'}</span>
            </button>
          </div>
        </form>
      )}

      {tab === 'restore' && (
        <form key="restore-vault-form" onSubmit={handleRestore}>
          <AlertBanner variant="teal" icon={Lock} role="note">
            Select your exported <code className="font-mono">.medchain-vault.json</code> backup file and provide the original passphrase used during export.
          </AlertBanner>

          <div className="form-group" style={{ marginTop: '16px' }}>
            <label htmlFor="vault-restore-file" className="form-label">
              Select Backup File (.medchain-vault.json)
            </label>
            <input
              id="vault-restore-file"
              type="file"
              accept=".json,.medchain-vault.json"
              onChange={handleFileChange}
              className="form-input"
              required
            />
            {restoreFile && (
              <span className="profile-field-hint">Selected: {restoreFile.name}</span>
            )}
          </div>

          <div className="form-group">
            <label htmlFor="vault-restore-pass" className="form-label">
              Backup Passphrase
            </label>
            <input
              id="vault-restore-pass"
              type="password"
              className="input-field"
              value={restorePassphrase}
              onChange={(e) => setRestorePassphrase(e.target.value)}
              placeholder="Enter vault passphrase"
              required
            />
          </div>

          <div className="action-row" style={{ width: '100%' }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading} aria-busy={loading}>
              <Upload size={16} aria-hidden="true" />
              <span>{loading ? 'Decrypting Vault...' : 'Restore Keys to Browser'}</span>
            </button>
          </div>
        </form>
      )}

      {tab === 'clear' && (
        <div className="dashboard-stack">
          <AlertBanner variant="danger">
            <strong>Permanent Local Action:</strong> Clearing the key vault will delete all AES-256 keys stored in this browser's IndexedDB (<code className="font-mono">medchain_vault</code>). If your files are still stored remotely and you have not exported a backup, they will become permanently unreadable.
          </AlertBanner>

          <div className="action-row" style={{ width: '100%' }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger-outline"
              onClick={handleClearVault}
              disabled={loading}
              aria-busy={loading}
            >
              <Trash2 size={16} aria-hidden="true" />
              <span>Clear All Stored Keys Now</span>
            </button>
          </div>
        </div>
      )}
      </Modal>

      <ConfirmModal
        isOpen={confirmClearOpen}
        onClose={() => setConfirmClearOpen(false)}
        onConfirm={executeClearVault}
        title="Clear All Stored Keys"
        message="Are you sure you want to completely erase all keys in your browser key vault?"
        confirmLabel="Erase Key Vault"
        variant="danger"
        busy={loading}
      />
    </>
  );
}
