export const formatDoctorName = (name) => {
  if (!name) return '';
  const trimmed = String(name).trim();
  if (!trimmed) return '';
  if (trimmed.toLowerCase() === 'doctor') return 'Doctor';
  const drRegex = new RegExp('^dr\\.?\\s*', 'i');
  if (drRegex.test(trimmed)) {
    const cleanName = trimmed.replace(drRegex, '').trim();
    return cleanName ? `Dr. ${cleanName}` : 'Doctor';
  }
  return `Dr. ${trimmed}`;
};

export const getDisplayName = (user) => {
  if (!user) return '';
  if (user.role === 'doctor') {
    return formatDoctorName(user.name);
  }
  return user.name || '';
};

export const getUserInitial = (user) => {
  if (!user || !user.name) return user?.role === 'doctor' ? 'D' : 'P';
  if (user.role === 'doctor') {
    const drRegex = new RegExp('^dr\\.?\\s*', 'i');
    const cleanName = user.name.trim().replace(drRegex, '').trim();
    return (cleanName.charAt(0) || user.name.charAt(0) || 'D').toUpperCase();
  }
  return user.name.charAt(0).toUpperCase();
};

export const formatBytes = (bytes) => {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
};

export const parseExpiresAtMs = (expiresAt) => {
  if (!expiresAt && expiresAt !== 0) return null;
  if (typeof expiresAt === 'number' && Number.isFinite(expiresAt)) {
    return expiresAt > 1e12 ? expiresAt : expiresAt * 1000;
  }
  const parsed = Date.parse(String(expiresAt));
  return Number.isNaN(parsed) ? null : parsed;
};

export const formatRemainingCountdown = (expiresAt, nowMs = Date.now()) => {
  const targetMs = parseExpiresAtMs(expiresAt);
  if (targetMs === null) return null;
  const diffMs = targetMs - nowMs;
  if (diffMs <= 0) return 'Expired';
  const totalSec = Math.floor(diffMs / 1000);
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) {
    return `${hours}h ${String(mins).padStart(2, '0')}m`;
  }
  if (mins > 0) {
    return `${mins}m ${String(secs).padStart(2, '0')}s`;
  }
  return `${secs}s`;
};

export const formatOperationLabel = (operation) => {
  const labels = {
    package_fetch: 'Decrypted / Downloaded Package',
    ipfs_fetch: 'Fetched Encrypted Package (IPFS)',
    ai_summarize: 'Ephemeral AI Summary',
    ai_anomalies: 'AI Vitals Analysis'
  };
  return labels[operation] || operation || 'Accessed Document';
};
