import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { Shield, Lock, Eye, EyeOff, AlertTriangle, ArrowRight, Database, Siren, Check, X, User, Stethoscope, Sparkles } from 'lucide-react';

const COMMON_BLOCKLIST = [
  'password', 'password123', 'password123!', 'admin', 'admin123', 'admin123!',
  '12345678', 'welcome123', 'welcome123!', 'medchain', 'medchain123', 'medchain123!',
  'doctor123', 'doctor123!', 'patient123', 'patient123!'
];

export default function Register({ onToggleLogin }) {
  const { register } = useAuth();
  const [role, setRole] = useState('patient');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [dateOfBirth, setDateOfBirth] = useState('');
  const [bloodGroup, setBloodGroup] = useState('O+');

  const [specialization, setSpecialization] = useState('');
  const [licenseNumber, setLicenseNumber] = useState('');
  const [hospitalAffiliation, setHospitalAffiliation] = useState('');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const checkLength = password.length >= 8 && password.length <= 128;
  const checkCase = /[A-Z]/.test(password) && /[a-z]/.test(password);
  const checkDigitSymbol = /[0-9]/.test(password) && /[^A-Za-z0-9]/.test(password);
  const checkBlocklist = password.length > 0 && !COMMON_BLOCKLIST.includes(password.toLowerCase().trim());
  const isEmailInPassword = email && email.includes('@') && email.split('@')[0].length >= 3 && password.toLowerCase().includes(email.split('@')[0].toLowerCase());
  const isPasswordValid = checkLength && checkCase && checkDigitSymbol && checkBlocklist && !isEmailInPassword;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);

    if (!name.trim() || name.trim().length < 2) {
      setError('Please provide your full legal name (minimum 2 characters).');
      return;
    }

    if (!email.trim() || !email.includes('@')) {
      setError('Please provide a valid work or personal email address.');
      return;
    }

    if (!isPasswordValid) {
      if (!checkLength) {
        setError('Password must be between 8 and 128 characters.');
      } else if (!checkCase) {
        setError('Password must contain both uppercase and lowercase letters.');
      } else if (!checkDigitSymbol) {
        setError('Password must contain at least one number and one symbol.');
      } else if (!checkBlocklist) {
        setError('This password is on the common password blocklist. Please choose a more complex passphrase.');
      } else if (isEmailInPassword) {
        setError('Password cannot contain your email username.');
      } else {
        setError('Please satisfy all password security criteria before registering.');
      }
      return;
    }

    setLoading(true);
    try {
      const payload = {
        name,
        email,
        password,
        role
      };

      if (role === 'patient') {
        if (dateOfBirth) payload.date_of_birth = dateOfBirth;
        if (bloodGroup) payload.blood_group = bloodGroup;
      } else {
        if (specialization) payload.specialization = specialization;
        if (licenseNumber) payload.license_number = licenseNumber;
        if (hospitalAffiliation) payload.hospital_affiliation = hospitalAffiliation;
      }

      await register(payload);
    } catch (err) {
      setError(err.message || 'Registration failed. Please check the form.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-split-layout">
      <div className="auth-split-banner">
        <div className="auth-brand-badge">
          <div className="auth-brand-icon-box">
            <Shield size={24} color="#38BDF8" />
          </div>
          <div className="auth-brand-meta">
            <div className="auth-brand-name">
              MedChain
              <span className="auth-brand-chip">EHR LAB</span>
            </div>
            <div className="auth-brand-sub">Decentralized Health Records</div>
          </div>
        </div>

        <div className="auth-banner-content">
          <div className="auth-eyebrow">
            <Sparkles size={13} />
            Cryptographic Custody v2
          </div>
          <h1 className="auth-banner-heading">
            Create Your Cryptographic EHR Identity
          </h1>
          <p className="auth-banner-desc">
            Choose whether you are registering as a patient holding private AES-256-GCM vault keys or a clinician registering an asymmetric RSA-OAEP public key.
          </p>

          <div className="security-pillars-list">
            <div className="security-pillar-card">
              <div className="pillar-icon-box teal">
                <Lock size={18} color="#2DD4BF" />
              </div>
              <div>
                <div className="pillar-header">
                  <span className="pillar-title">Client-Side AES-256-GCM</span>
                  <span className="pillar-chip teal">WEBCRYPTO</span>
                </div>
                <div className="pillar-desc">
                  Vault keys never leave your browser IndexedDB without your passphrase-encrypted export.
                </div>
              </div>
            </div>

            <div className="security-pillar-card">
              <div className="pillar-icon-box blue">
                <Database size={18} color="#60A5FA" />
              </div>
              <div>
                <div className="pillar-header">
                  <span className="pillar-title">IPFS Multihash Integrity</span>
                  <span className="pillar-chip blue">MULTIHASH</span>
                </div>
                <div className="pillar-desc">
                  Pinata IPFS clusters pin encrypted packages addressable by SHA-256 content hashes.
                </div>
              </div>
            </div>

            <div className="security-pillar-card">
              <div className="pillar-icon-box red">
                <Siren size={18} color="#F87171" />
              </div>
              <div>
                <div className="pillar-header">
                  <span className="pillar-title">Zero-Knowledge Auditing</span>
                  <span className="pillar-chip red">GROTH16</span>
                </div>
                <div className="pillar-desc">
                  Merkle trees and Groth16 proofs guarantee emergency break-glass accountability.
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="auth-banner-footer">
          <span className="dot-indicator"></span>
          <span>NIST SP 800-63B-4 screening · Stateless double-submit CSRF · Strict SameSite cookies</span>
        </div>
      </div>

      <div className="auth-split-form-panel">
        <div className="auth-form-card" style={{ maxWidth: '520px' }}>
          <div className="auth-form-header">
            <div className="auth-form-header-badge">
              <Shield size={13} />
              <span>IDENTITY REGISTRATION</span>
            </div>
            <h2 className="auth-form-title">
              Create Account
            </h2>
            <p className="auth-form-subtitle">
              Select your role and configure your cryptographic profile
            </p>
          </div>

          <div style={{ marginBottom: '22px' }}>
            <label className="form-label" style={{ marginBottom: '8px' }}>
              Select System Role
            </label>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
              <button
                type="button"
                onClick={() => setRole('patient')}
                className={`role-select-card ${role === 'patient' ? 'selected' : ''}`}
              >
                <div className="role-icon-circle">
                  <User size={20} color={role === 'patient' ? '#2563EB' : '#64748B'} />
                </div>
                <div style={{ textAlign: 'left' }}>
                  <div style={{ fontWeight: 700, fontSize: '0.9375rem', color: '#0F172A' }}>Patient</div>
                  <div style={{ fontSize: '0.75rem', color: '#64748B' }}>AES-256 Vault Owner</div>
                </div>
              </button>

              <button
                type="button"
                onClick={() => setRole('doctor')}
                className={`role-select-card ${role === 'doctor' ? 'selected' : ''}`}
              >
                <div className="role-icon-circle">
                  <Stethoscope size={20} color={role === 'doctor' ? '#2563EB' : '#64748B'} />
                </div>
                <div style={{ textAlign: 'left' }}>
                  <div style={{ fontWeight: 700, fontSize: '0.9375rem', color: '#0F172A' }}>Doctor</div>
                  <div style={{ fontSize: '0.75rem', color: '#64748B' }}>Clinician Workspace</div>
                </div>
              </button>
            </div>
          </div>

          {error && (
            <div className="alert alert-danger" role="alert" id="register-error-desc" style={{ marginBottom: '18px' }}>
              <AlertTriangle size={18} color="#DC2626" style={{ flexShrink: 0 }} />
              <span style={{ fontSize: '0.875rem' }}>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '14px' }}>
              <div className="form-group" style={{ margin: 0 }}>
                <label htmlFor="reg-name" className="form-label">
                  Full Name
                </label>
                <input
                  id="reg-name"
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={role === 'patient' ? 'Jane Doe' : 'Dr. Sarah Connor'}
                  className="form-input"
                  autoComplete="name"
                />
              </div>

              <div className="form-group" style={{ margin: 0 }}>
                <label htmlFor="reg-email" className="form-label">
                  Email Address
                </label>
                <input
                  id="reg-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@hospital.org"
                  className="form-input"
                  autoComplete="email"
                />
              </div>
            </div>

            <div className="form-group" style={{ marginBottom: '14px' }}>
              <label htmlFor="reg-password" className="form-label">
                Master Account Password
              </label>
              <div className="form-input-wrap">
                <input
                  id="reg-password"
                  type={showPassword ? "text" : "password"}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Create complex password"
                  className="form-input"
                  style={{ paddingRight: '40px' }}
                  autoComplete="new-password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="password-toggle-btn"
                  title={showPassword ? "Hide password" : "Show password"}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>

              <div className="password-checklist">
                <div style={{ fontSize: '0.75rem', fontWeight: 700, color: '#475569', marginBottom: '6px' }}>
                  Password Security Checklist (Policy Screened):
                </div>
                <div className="checklist-grid">
                  <div className={`checklist-item ${checkLength ? 'valid' : ''}`}>
                    {checkLength ? <Check size={13} color="#16A34A" /> : <X size={13} color="#94A3B8" />}
                    <span>8 to 128 characters</span>
                  </div>
                  <div className={`checklist-item ${checkCase ? 'valid' : ''}`}>
                    {checkCase ? <Check size={13} color="#16A34A" /> : <X size={13} color="#94A3B8" />}
                    <span>Upper & lowercase</span>
                  </div>
                  <div className={`checklist-item ${checkDigitSymbol ? 'valid' : ''}`}>
                    {checkDigitSymbol ? <Check size={13} color="#16A34A" /> : <X size={13} color="#94A3B8" />}
                    <span>Number & symbol</span>
                  </div>
                  <div className={`checklist-item ${checkBlocklist ? 'valid' : ''}`}>
                    {checkBlocklist ? <Check size={13} color="#16A34A" /> : <X size={13} color="#94A3B8" />}
                    <span>Not in common blocklist</span>
                  </div>
                </div>
              </div>
            </div>

            {role === 'patient' ? (
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '20px' }}>
                <div className="form-group" style={{ margin: 0 }}>
                  <label htmlFor="reg-dob" className="form-label">
                    Date of Birth
                  </label>
                  <input
                    id="reg-dob"
                    type="date"
                    value={dateOfBirth}
                    onChange={(e) => setDateOfBirth(e.target.value)}
                    className="form-input"
                  />
                </div>
                <div className="form-group" style={{ margin: 0 }}>
                  <label htmlFor="reg-blood" className="form-label">
                    Blood Group
                  </label>
                  <select
                    id="reg-blood"
                    value={bloodGroup}
                    onChange={(e) => setBloodGroup(e.target.value)}
                    className="form-input"
                  >
                    <option value="O+">O positive (O+)</option>
                    <option value="O-">O negative (O-)</option>
                    <option value="A+">A positive (A+)</option>
                    <option value="A-">A negative (A-)</option>
                    <option value="B+">B positive (B+)</option>
                    <option value="B-">B negative (B-)</option>
                    <option value="AB+">AB positive (AB+)</option>
                    <option value="AB-">AB negative (AB-)</option>
                  </select>
                </div>
              </div>
            ) : (
              <div style={{ marginBottom: '20px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '14px' }}>
                  <div className="form-group" style={{ margin: 0 }}>
                    <label htmlFor="reg-spec" className="form-label">
                      Specialization
                    </label>
                    <input
                      id="reg-spec"
                      type="text"
                      value={specialization}
                      onChange={(e) => setSpecialization(e.target.value)}
                      placeholder="e.g. Cardiology"
                      className="form-input"
                    />
                  </div>
                  <div className="form-group" style={{ margin: 0 }}>
                    <label htmlFor="reg-lic" className="form-label">
                      License Number
                    </label>
                    <input
                      id="reg-lic"
                      type="text"
                      value={licenseNumber}
                      onChange={(e) => setLicenseNumber(e.target.value)}
                      placeholder="e.g. MED-849201"
                      className="form-input"
                    />
                  </div>
                </div>
                <div className="form-group" style={{ margin: 0 }}>
                  <label htmlFor="reg-hosp" className="form-label">
                    Hospital Affiliation
                  </label>
                  <input
                    id="reg-hosp"
                    type="text"
                    value={hospitalAffiliation}
                    onChange={(e) => setHospitalAffiliation(e.target.value)}
                    placeholder="e.g. Metropolitan General Hospital"
                    className="form-input"
                  />
                </div>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="auth-submit-btn"
              aria-busy={loading ? "true" : "false"}
            >
              {loading ? (
                <>
                  <span className="spinner-inline"></span>
                  <span>Registering Identity...</span>
                </>
              ) : (
                <>
                  <span>Create Account & Sign In</span>
                  <ArrowRight size={16} />
                </>
              )}
            </button>
          </form>

          <div className="auth-card-footer">
            Already registered on MedChain?{' '}
            <button
              type="button"
              onClick={onToggleLogin}
              className="auth-card-link-btn"
            >
              Sign In Instead
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
