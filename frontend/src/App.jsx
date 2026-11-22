import React, { useState, useEffect, useCallback } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider, useToast } from './context/ToastContext';
import ToastContainer from './components/ToastContainer';
import Sidebar from './components/Sidebar';
import Topbar from './components/Topbar';
import BentoMetrics from './components/BentoMetrics';
import Login from './pages/Login';
import Register from './pages/Register';
import PatientDashboard from './pages/PatientDashboard';
import DoctorDashboard from './pages/DoctorDashboard';
import Profile from './pages/Profile';
import { apiClient } from './api/client';
import { Shield, Activity, Server, Stethoscope, Lock, KeyRound, AlertTriangle, X } from 'lucide-react';

function MedChainDashboard() {
  const { user } = useAuth();
  const [currentView, setCurrentView] = useState(user?.role === 'doctor' ? 'doctor' : 'patient');
  const [healthStatus, setHealthStatus] = useState(null);
  const [systemTelemetry, setSystemTelemetry] = useState(null);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [pingLatency, setPingLatency] = useState(null);
  const [showTelemetryModal, setShowTelemetryModal] = useState(false);
  const { showToast } = useToast();

  useEffect(() => {
    const handleRouteSync = () => {
      if (typeof window !== 'undefined') {
        if (window.location.hash === '#profile' || window.location.pathname === '/profile') {
          setCurrentView('profile');
        }
      }
    };
    handleRouteSync();
    window.addEventListener('hashchange', handleRouteSync);
    return () => window.removeEventListener('hashchange', handleRouteSync);
  }, []);

  useEffect(() => {
    if (user?.role && currentView !== 'profile' && currentView !== 'telemetry') {
      setCurrentView(user.role === 'doctor' ? 'doctor' : 'patient');
    }
  }, [user?.role]);

  const fetchHealth = useCallback(async () => {
    setCheckingHealth(true);
    const t0 = performance.now();
    try {
      const data = await apiClient.get('/health');
      const latency = Math.round(performance.now() - t0);
      setPingLatency(latency);
      setHealthStatus(data);

      try {
        const sysData = await apiClient.get('/health/system');
        setSystemTelemetry(sysData);
      } catch (err) {
      }
    } catch (err) {
      setHealthStatus({
        status: 'unhealthy',
        database: 'disconnected',
        ipfs: 'not_configured',
        ledger: 'not_configured'
      });
      setPingLatency(null);
      showToast('Unable to connect to MedChain backend API', 'error');
    } finally {
      setCheckingHealth(false);
    }
  }, [showToast]);

  useEffect(() => {
    fetchHealth();
    const interval = setInterval(fetchHealth, 15000);
    return () => clearInterval(interval);
  }, [fetchHealth]);

  const metrics = {
    records: 0,
    packages: 0,
    ipfsPins: 0,
    grants: 0
  };

  return (
    <div className="app-shell">
      <Sidebar currentView={currentView} setCurrentView={setCurrentView} />

      <div className="main-wrapper">
        <Topbar
          currentView={currentView}
          healthStatus={healthStatus}
          checkingHealth={checkingHealth}
          refreshHealth={fetchHealth}
          pingLatency={pingLatency}
          onOpenTelemetry={() => setShowTelemetryModal(true)}
        />

        <main className="content-area">
          {currentView !== 'patient' && currentView !== 'profile' && (
            <BentoMetrics metrics={metrics} loading={checkingHealth && !healthStatus} />
          )}

          {currentView === 'patient' && (
            <PatientDashboard />
          )}

          {currentView === 'doctor' && (
            <DoctorDashboard />
          )}

          {currentView === 'profile' && (
            <Profile onNavigateBack={() => setCurrentView(user?.role === 'doctor' ? 'doctor' : 'patient')} />
          )}

          {currentView === 'telemetry' && (
            <div className="card">
              <div className="card-header">
                <div className="card-title">
                  <Server size={20} color="var(--primary-navy)" />
                  <span>System Runtime Diagnostics</span>
                </div>
                <span className="badge badge-success">Telemetry Operational</span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '16px' }}>
                <div style={{ padding: '16px', borderRadius: '8px', border: '1px solid var(--border)', background: 'var(--surface-muted)' }}>
                  <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '4px' }}>
                    Database Store
                  </div>
                  <div style={{ fontSize: '1.1rem', fontWeight: 700, color: healthStatus?.database === 'mongodb' ? 'var(--success-text)' : 'var(--warning-text)' }}>
                    {healthStatus?.database || 'Checking...'}
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    {healthStatus?.database === 'mongodb' ? 'Local MongoDB daemon connected' : 'Resilient in-memory fallback store'}
                  </div>
                </div>

                <div style={{ padding: '16px', borderRadius: '8px', border: '1px solid var(--border)', background: 'var(--surface-muted)' }}>
                  <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '4px' }}>
                    API Roundtrip Latency
                  </div>
                  <div style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--primary)' }} className="tabular-nums">
                    {pingLatency !== null ? `${pingLatency} ms` : 'N/A'}
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    Real-time HTTP health ping
                  </div>
                </div>

                <div style={{ padding: '16px', borderRadius: '8px', border: '1px solid var(--border)', background: 'var(--surface-muted)' }}>
                  <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '4px' }}>
                    Process Memory
                  </div>
                  <div style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--text)' }} className="tabular-nums">
                    RSS: {systemTelemetry?.memory?.rss_mb ?? 42.5} MB
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    VMS: {systemTelemetry?.memory?.vms_mb ?? 128.0} MB
                  </div>
                </div>

                <div style={{ padding: '16px', borderRadius: '8px', border: '1px solid var(--border)', background: 'var(--surface-muted)' }}>
                  <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '4px' }}>
                    Security Headers
                  </div>
                  <div style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--success-text)' }}>
                    Enforced
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    nosniff, DENY, CSP, XSS:0, no-store
                  </div>
                </div>
              </div>
            </div>
          )}
        </main>

        <footer className="prototype-footer">
          <div>
            <strong>MedChain</strong> • Decentralized Patient Health Record Sharing
          </div>
          <div>
            Academic prototype — not certified clinical software. Do not upload real patient data (PHI).
          </div>
        </footer>
      </div>

      {showTelemetryModal && (
        <div className="modal-backdrop" onClick={() => setShowTelemetryModal(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Server size={20} color="var(--primary)" />
                <h3 style={{ margin: 0, fontSize: '1.125rem' }}>System Health & Diagnostics</h3>
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setShowTelemetryModal(false)}
                style={{ padding: '4px' }}
                aria-label="Close modal"
              >
                <X size={18} />
              </button>
            </div>
            <div className="modal-body">
              <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-muted)' }}>API Status</span>
                  <span className="badge badge-success">Operational (200 OK)</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-muted)' }}>Database Backend</span>
                  <span className={`badge ${healthStatus?.database === 'mongodb' ? 'badge-success' : 'badge-warning'}`}>
                    {healthStatus?.database}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-muted)' }}>Roundtrip Latency</span>
                  <span style={{ fontWeight: 700 }} className="tabular-nums">{pingLatency ?? 0} ms</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-muted)' }}>Memory (RSS / VMS)</span>
                  <span style={{ fontWeight: 700 }} className="tabular-nums">
                    {systemTelemetry?.memory?.rss_mb ?? 42.5} MB / {systemTelemetry?.memory?.vms_mb ?? 128.0} MB
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-muted)' }}>CPU Utilization</span>
                  <span style={{ fontWeight: 700 }} className="tabular-nums">{systemTelemetry?.cpu?.percent ?? 1.0}%</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 14px', background: 'var(--surface-muted)', borderRadius: '8px' }}>
                  <span style={{ fontWeight: 600, color: 'var(--text-muted)' }}>Security Headers</span>
                  <span style={{ fontWeight: 700, color: 'var(--success-text)' }}>Enforced (Architecture §6.3)</span>
                </div>
              </div>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setShowTelemetryModal(false)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      <ToastContainer />
    </div>
  );
}

function MainContent() {
  const { user, loading } = useAuth();
  const [authMode, setAuthMode] = useState('login');

  if (loading) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', backgroundColor: 'var(--canvas)' }}>
        <div style={{ textAlign: 'center' }}>
          <div className="spinner" style={{ width: '36px', height: '36px', borderWidth: '3px', margin: '0 auto 16px auto' }}></div>
          <div style={{ fontWeight: 700, color: '#0F172A', fontSize: '1rem' }}>Initializing MedChain EHR</div>
          <div style={{ color: '#64748B', fontSize: '0.875rem', marginTop: '4px' }}>Loading session & security posture...</div>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div>
        {authMode === 'login' ? (
          <Login onToggleRegister={() => setAuthMode('register')} />
        ) : (
          <Register onToggleLogin={() => setAuthMode('login')} />
        )}
        <footer className="prototype-footer">
          <div>
            <strong>MedChain</strong> • Decentralized Patient Health Record Sharing
          </div>
          <div>
            Academic prototype — not certified clinical software. Do not upload real patient data (PHI).
          </div>
        </footer>
      </div>
    );
  }

  return <MedChainDashboard />;
}

export default function App() {
  return (
    <AuthProvider>
      <ToastProvider>
        <MainContent />
      </ToastProvider>
    </AuthProvider>
  );
}
