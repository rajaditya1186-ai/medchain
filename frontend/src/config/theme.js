export const THEME_COLORS = {
  primary: '#2563EB',
  primaryHover: '#1D4ED8',
  primaryActive: '#1E40AF',
  primaryLight: '#EFF6FF',
  primaryDark: '#0F172A',
  primaryNavy: '#1E3A8A',
  teal: '#0D9488',
  tealHover: '#0F766E',
  tealLight: '#F0FDFA',
  tealText: '#0F766E',
  success: '#16A34A',
  successLight: '#ECFDF5',
  successText: '#15803D',
  warning: '#D97706',
  warningLight: '#FFFBEB',
  warningText: '#B45309',
  danger: '#DC2626',
  dangerLight: '#FEF2F2',
  dangerText: '#B91C1C',
  text: '#0F172A',
  textMuted: '#475569',
  canvas: '#F8FAFC',
  surface: '#FFFFFF',
  surfaceMuted: '#F1F5F9',
  border: '#E2E8F0',
  borderStrong: '#CBD5E1',
  accentPurple: '#7C3AED'
};

export const VITAL_CHART_CONFIG = {
  heart_rate: { label: 'Heart Rate', unit: 'bpm', color: THEME_COLORS.primary, normalMin: 60, normalMax: 100 },
  systolic_bp: { label: 'Systolic BP', unit: 'mmHg', color: THEME_COLORS.teal, normalMin: 90, normalMax: 130 },
  diastolic_bp: { label: 'Diastolic BP', unit: 'mmHg', color: THEME_COLORS.primaryHover, normalMin: 60, normalMax: 85 },
  spo2: { label: 'SpO2', unit: '%', color: THEME_COLORS.success, normalMin: 95, normalMax: 100 },
  temperature: { label: 'Temperature', unit: '°C', color: THEME_COLORS.warning, normalMin: 36.1, normalMax: 37.5 },
  glucose: { label: 'Glucose', unit: 'mg/dL', color: THEME_COLORS.accentPurple, normalMin: 70, normalMax: 140 },
  respiratory_rate: { label: 'Resp. Rate', unit: '/min', color: THEME_COLORS.tealText, normalMin: 12, normalMax: 20 },
  hba1c: { label: 'HbA1c', unit: '%', color: THEME_COLORS.danger, normalMin: 4.0, normalMax: 5.7 },
  hemoglobin: { label: 'Hemoglobin', unit: 'g/dL', color: THEME_COLORS.primaryActive, normalMin: 12.0, normalMax: 17.5 },
  creatinine: { label: 'Creatinine', unit: 'mg/dL', color: THEME_COLORS.warningText, normalMin: 0.6, normalMax: 1.3 },
  cholesterol: { label: 'Total Cholesterol', unit: 'mg/dL', color: THEME_COLORS.primaryNavy, normalMin: 125, normalMax: 200 }
};

export const DESIGN_SYSTEM_TOKENS = {
  breakpoints: {
    mobile: 640,
    tablet: 1024,
    desktop: 1280
  },
  spacingPx: [4, 8, 12, 16, 20, 24, 32, 48],
  radiiPx: {
    xs: 4,
    sm: 8,
    md: 12,
    lg: 16,
    xl: 20,
    pill: 9999
  }
};
