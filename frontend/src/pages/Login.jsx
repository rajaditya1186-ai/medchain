import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { ENABLE_DEMO_LOGIN, DEMO_CREDENTIALS } from '../config/constants';
import { Shield, Lock, Eye, EyeOff, AlertTriangle, ArrowRight, Database, Siren, Sparkles, User, Stethoscope } from 'lucide-react';
import { AlertBanner } from '../components/ui';

export default function Login({ onToggleRegister }) {
  const { login } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [activeDemo, setActiveDemo] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    if (!email.trim() || !email.includes('@')) {
      setError('Please enter your registered email address.');
      return;
    }
    if (!password) {
      setError('Please enter your account password.');
      return;
    }
    setLoading(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err.message || 'Login failed. Please verify your credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickFill = (role) => {
    setActiveDemo(role);
    if (role === 'patient') {
      setEmail(DEMO_CREDENTIALS.patientEmail);
      setPassword(DEMO_CREDENTIALS.patientPassword);
    } else {
      setEmail(DEMO_CREDENTIALS.doctorEmail);
      setPassword(DEMO_CREDENTIALS.doctorPassword);
    }
  };

  const hasDemoCredentials =
    ENABLE_DEMO_LOGIN &&
    Boolean(DEMO_CREDENTIALS.patientEmail && DEMO_CREDENTIALS.patientPassword) &&
    Boolean(DEMO_CREDENTIALS.doctorEmail && DEMO_CREDENTIALS.doctorPassword);

  const isLockout = error && (error.toLowerCase().includes('locked') || error.toLowerCase().includes('429'));

  return (
    <div className="auth-split-layout">
      <div className="auth-split-banner">
        <div className="auth-brand-badge">
          <div className="auth-brand-icon-box" aria-hidden="true">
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
            <Sparkles size={13} aria-hidden="true" />
            <span>Cryptographic Custody v2</span>
          </div>
          <h1 className="auth-banner-heading">
            Decentralized EHR with Patient Cryptographic Custody
          </h1>
          <p className="auth-banner-desc">
            Zero-knowledge health record exchange architecture. Plaintext files never reach central servers, relational databases, or the distributed ledger.
          </p>

          <div className="security-pillars-list">
            <div className="security-pillar-card">
              <div className="pillar-icon-box teal" aria-hidden="true">
                <Lock size={18} color="#2DD4BF" />
              </div>
              <div>
                <div className="pillar-header">
                  <span className="pillar-title">Client-Side AES-256-GCM</span>
                  <span className="pillar-chip teal">WEBCRYPTO</span>
                </div>
                <div className="pillar-desc">
                  Hardware-accelerated authenticated encryption with SHA-256 AAD binding strictly in browser memory.
                </div>
              </div>
            </div>

            <div className="security-pillar-card">
              <div className="pillar-icon-box blue" aria-hidden="true">
                <Database size={18} color="#60A5FA" />
              </div>
              <div>
                <div className="pillar-header">
                  <span className="pillar-title">IPFS Content Addressing</span>
                  <span className="pillar-chip blue">MULTIHASH</span>
                </div>
                <div className="pillar-desc">
                  Immutable distributed pinning of ciphertext packages verified by cryptographic multihash digests.
                </div>
              </div>
            </div>

            <div className="security-pillar-card">
              <div className="pillar-icon-box red" aria-hidden="true">
                <Siren size={18} color="#F87171" />
              </div>
              <div>
                <div className="pillar-header">
                  <span className="pillar-title">Merkle-ZKP Break-Glass</span>
                  <span className="pillar-chip red">GROTH16</span>
                </div>
                <div className="pillar-desc">
                  Groth16 zero-knowledge proofs over BN254 for emergency clinical access with permanent audit trails.
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="auth-banner-footer">
          <span className="dot-indicator" aria-hidden="true" />
          <span>NIST SP 800-63B-4 screening · Stateless double-submit CSRF · Strict SameSite cookies</span>
        </div>
      </div>

      <div className="auth-split-form-panel">
        <div className="auth-form-card">
          <div className="auth-form-header">
            <div className="auth-form-header-badge">
              <Shield size={13} aria-hidden="true" />
              <span>CLINICAL AUTHENTICATION</span>
            </div>
            <h2 className="auth-form-title">Sign in to MedChain</h2>
            <p className="auth-form-subtitle">
              Access patient records or clinician consultation workspace
            </p>
          </div>

          {isLockout ? (
            <div className="alert-lockout" role="alert" id="auth-error-desc">
              <div style={{ display: 'flex', gap: '12px' }}>
                <AlertTriangle size={20} color="var(--danger)" style={{ flexShrink: 0, marginTop: '2px' }} aria-hidden="true" />
                <div>
                  <div style={{ fontWeight: 700, color: 'var(--danger-text)', fontSize: '0.875rem', marginBottom: '4px' }}>
                    Brute-Force Lockout Activated (HTTP 429)
                  </div>
                  <div style={{ color: 'var(--danger-text)', fontSize: '0.8125rem', lineHeight: 1.5 }}>
                    {error}
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--danger-text)', marginTop: '6px', fontWeight: 600 }}>
                    Defense policy: 5 consecutive failed attempts trigger a 15-minute lockout.
                  </div>
                </div>
              </div>
            </div>
          ) : error ? (
            <AlertBanner variant="danger" id="auth-error-desc" style={{ marginBottom: '18px' }}>
              {error}
            </AlertBanner>
          ) : null}

          <form onSubmit={handleSubmit} noValidate>
            <div className="form-group">
              <label htmlFor="login-email" className="form-label">
                Work or Patient Email Address
              </label>
              <div className="form-input-wrap">
                <input
                  id="login-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@organization.com"
                  className="form-input"
                  aria-describedby={error ? 'auth-error-desc' : undefined}
                  autoComplete="email"
                />
              </div>
            </div>

            <div className="form-group" style={{ marginBottom: '22px' }}>
              <div className="form-label-row">
                <label htmlFor="login-password" className="form-label">
                  Account Password
                </label>
              </div>
              <div className="form-input-wrap">
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="form-input"
                  style={{ paddingRight: '42px' }}
                  aria-describedby={error ? 'auth-error-desc' : undefined}
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="password-toggle-btn"
                  title={showPassword ? 'Hide password' : 'Show password'}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="auth-submit-btn"
              aria-busy={loading ? 'true' : 'false'}
            >
              {loading ? (
                <>
                  <span className="spinner-inline" aria-hidden="true" />
                  <span>Verifying Credentials...</span>
                </>
              ) : (
                <>
                  <span>Sign In</span>
                  <ArrowRight size={16} aria-hidden="true" />
                </>
              )}
            </button>
          </form>

          {hasDemoCredentials && (
            <div className="quickfill-section">
              <div className="quickfill-header">
                <span className="quickfill-title">
                  <Sparkles size={13} color="var(--teal)" aria-hidden="true" />
                  <span>1-Click Demo Credentials</span>
                </span>
                <span className="quickfill-pill">Instant Fill</span>
              </div>
              <div className="quickfill-grid">
                <button
                  type="button"
                  onClick={() => handleQuickFill('patient')}
                  className={`quickfill-btn patient ${activeDemo === 'patient' ? 'active' : ''}`}
                >
                  <div className="quickfill-icon-box patient" aria-hidden="true">
                    <User size={16} />
                  </div>
                  <div>
                    <div className="quickfill-text-title">Demo Patient</div>
                    <div className="quickfill-text-sub">Jane Patient (AES Vault)</div>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => handleQuickFill('doctor')}
                  className={`quickfill-btn doctor ${activeDemo === 'doctor' ? 'active' : ''}`}
                >
                  <div className="quickfill-icon-box doctor" aria-hidden="true">
                    <Stethoscope size={16} />
                  </div>
                  <div>
                    <div className="quickfill-text-title">Demo Doctor</div>
                    <div className="quickfill-text-sub">Dr. Clinician (RSA-OAEP)</div>
                  </div>
                </button>
              </div>
            </div>
          )}

          <div className="auth-card-footer">
            Don&apos;t have an account yet?{' '}
            <button type="button" onClick={onToggleRegister} className="auth-card-link-btn">
              Create MedChain Account
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
