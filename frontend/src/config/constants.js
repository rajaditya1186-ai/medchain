const env = (typeof import.meta !== 'undefined' && import.meta.env) ? import.meta.env : {};

export const API_BASE_URL = env.VITE_API_BASE_URL
  || (typeof window !== 'undefined' && window.location.hostname === '127.0.0.1'
    ? 'http://127.0.0.1:8000'
    : 'http://localhost:8000');

export const MAX_PLAINTEXT_BYTES = Number(env.VITE_MAX_PLAINTEXT_BYTES) || (10 * 1024 * 1024);

export const ENABLE_DEMO_LOGIN = env.VITE_ENABLE_DEMO_LOGIN === 'true';
export const ALLOW_DEMO_ETA_KEY = env.VITE_ALLOW_DEMO_ETA_KEY === 'true';
export const ETA_PRIVATE_KEY_ENV = env.VITE_ETA_PRIVATE_KEY_PEM || '';

export const DEMO_CREDENTIALS = {
  patientEmail: env.VITE_DEMO_PATIENT_EMAIL || '',
  patientPassword: env.VITE_DEMO_PATIENT_PASSWORD || '',
  doctorEmail: env.VITE_DEMO_DOCTOR_EMAIL || '',
  doctorPassword: env.VITE_DEMO_DOCTOR_PASSWORD || ''
};

export const DISALLOWED_COMMON_PASSWORDS = [
  'password', 'password123', 'password123!',
  'admin', 'admin123', 'admin123!',
  'welcome123', 'welcome123!',
  'qwerty123', 'qwerty123!',
  '12345678',
  'medchain', 'medchain123', 'medchain123!',
  'doctor123', 'doctor123!',
  'patient123', 'patient123!'
];
