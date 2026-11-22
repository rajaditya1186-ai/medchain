export const formatDoctorName = (name) => {
  if (!name) return '';
  const trimmed = name.trim();
  const drRegex = new RegExp('^dr\\.?\\s*', 'i');
  if (drRegex.test(trimmed)) {
    const cleanName = trimmed.replace(drRegex, '').trim();
    return `Dr. ${cleanName}`;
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
