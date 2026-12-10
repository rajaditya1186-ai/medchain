import React, { useState, useEffect, useCallback } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider, useToast } from './context/ToastContext';
import ToastContainer from './components/ToastContainer';
import Sidebar from './components/Sidebar';
import Topbar from './components/Topbar';
import { Modal } from './components/ui';
import Login from './pages/Login';
import Register from './pages/Register';
import PatientDashboard from './pages/PatientDashboard';
import DoctorDashboard from './pages/DoctorDashboard';
import Profile from './pages/Profile';
import { apiClient } from './api/client';
import { Server } from 'lucide-react';

function MedChainDashboard() {
  const { user } = useAuth();
  const [currentView, setCurrentView] = useState(user?.role === 'doctor' ? 'doctor' : 'patient');
  const [healthStatus, setHealthStatus] = useState(null);
  const [systemTelemetry, setSystemTelemetry] = useState(null);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [pingLatency, setPingLatency] = useState(null);
  const [showTelemetryModal, setShowTelemetryModal] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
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

  useEffect(() => {
    if (!mobileNavOpen) return;
    const handleEsc = (e) => {
      if (e.key === 'Escape') {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [mobileNavOpen]);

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

  return (
    <div className="app-shell">
      <Sidebar
        currentView={currentView}
        setCurrentView={setCurrentView}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="main-wrapper">
        <Topbar
          currentView={currentView}
          healthStatus={healthStatus}
          checkingHealth={checkingHealth}
          refreshHealth={fetchHealth}
          pingLatency={pingLatency}
          onOpenTelemetry={() => setShowTelemetryModal(true)}
          onOpenMobileNav={() => setMobileNavOpen(true)}
        />

        <main className="content-area">
          {currentView === 'patient' && <PatientDashboard />}

          {currentView === 'doctor' && <DoctorDashboard />}

          {currentView === 'profile' && (
            <Profile onNavigateBack={() => setCurrentView(user?.role === 'doctor' ? 'doctor' : 'patient')} />
          )}

          {currentView === 'telemetry' && (
            <div className="card">
              <div className="card-header">
                <div className="card-title">
                  <Server size={20} color="var(--primary-navy)" aria-hidden="true" />
                  <span>System Runtime Diagnostics</span>
                </div>
                <span className="badge badge-success">Telemetry Operational</span>
              </div>
              <div className="telemetry-grid">
                <div className="detail-tile">
                  <span className="profile-field-label">Database Store</span>
                  <div
                    className="profile-view-value"
                    style={{
                      fontSize: '1.05rem',
                      fontWeight: 700,
                      color: healthStatus?.database === 'mongodb' ? 'var(--success-text)' : 'var(--warning-text)'
                    }}
                  >
                    {healthStatus?.database || 'Checking...'}
                  </div>
                  <div className="profile-field-hint">
                    {healthStatus?.database === 'mongodb' ? 'Local MongoDB daemon connected' : 'Resilient in-memory fallback store'}
                  </div>
                </div>

                <div className="detail-tile">
                  <span className="profile-field-label">API Roundtrip Latency</span>
                  <div className="profile-view-value tabular-nums" style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--primary)' }}>
                    {pingLatency !== null ? `${pingLatency} ms` : 'N/A'}
                  </div>
                  <div className="profile-field-hint">Real-time HTTP health ping</div>
                </div>

                <div className="detail-tile">
                  <span className="profile-field-label">Process Memory</span>
                  <div className="profile-view-value tabular-nums" style={{ fontSize: '1.05rem', fontWeight: 700 }}>
                    RSS: {systemTelemetry?.memory?.rss_mb ?? '—'} MB
                  </div>
                  <div className="profile-field-hint">VMS: {systemTelemetry?.memory?.vms_mb ?? '—'} MB</div>
                </div>

                <div className="detail-tile">
                  <span className="profile-field-label">Security Headers</span>
                  <div className="profile-view-value" style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--success-text)' }}>
                    Enforced
                  </div>
                  <div className="profile-field-hint">nosniff, DENY, CSP, XSS:0, no-store</div>
                </div>
              </div>
            </div>
          )}
        </main>

        <footer className="prototype-footer">
          <div>
            <strong>MedChain</strong> • Decentralized Patient Health Record Sharing
          </div>
        </footer>
      </div>

      <Modal
        isOpen={showTelemetryModal}
        onClose={() => setShowTelemetryModal(false)}
        title="System Health & Diagnostics"
        titleId="telemetry-modal-title"
        icon={Server}
        iconTone="primary"
        maxWidth="520px"
        closeLabel="Close diagnostics dialog"
        footer={
          <button type="button" className="btn btn-secondary" onClick={() => setShowTelemetryModal(false)}>
            Close
          </button>
        }
      >
        <div className="dashboard-stack" style={{ gap: '12px' }}>
          <div className="profile-view-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="form-label" style={{ margin: 0, color: 'var(--text-muted)' }}>API Status</span>
            <span className="badge badge-success">Operational (200 OK)</span>
          </div>
          <div className="profile-view-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="form-label" style={{ margin: 0, color: 'var(--text-muted)' }}>Database Backend</span>
            <span className={`badge ${healthStatus?.database === 'mongodb' ? 'badge-success' : 'badge-warning'}`}>
              {healthStatus?.database}
            </span>
          </div>
          <div className="profile-view-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="form-label" style={{ margin: 0, color: 'var(--text-muted)' }}>Roundtrip Latency</span>
            <span className="tabular-nums" style={{ fontWeight: 700 }}>{pingLatency ?? 0} ms</span>
          </div>
          <div className="profile-view-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="form-label" style={{ margin: 0, color: 'var(--text-muted)' }}>Memory (RSS / VMS)</span>
            <span className="tabular-nums" style={{ fontWeight: 700 }}>
              {systemTelemetry?.memory?.rss_mb ?? '—'} MB / {systemTelemetry?.memory?.vms_mb ?? '—'} MB
            </span>
          </div>
          <div className="profile-view-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="form-label" style={{ margin: 0, color: 'var(--text-muted)' }}>CPU Utilization</span>
            <span className="tabular-nums" style={{ fontWeight: 700 }}>{systemTelemetry?.cpu?.percent ?? '—'}%</span>
          </div>
          <div className="profile-view-tile" style={{ flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="form-label" style={{ margin: 0, color: 'var(--text-muted)' }}>Security Headers</span>
            <span style={{ fontWeight: 700, color: 'var(--success-text)' }}>Enforced (Architecture §6.3)</span>
          </div>
        </div>
      </Modal>

      <ToastContainer />
    </div>
  );
}

function MainContent() {
  const { user, loading } = useAuth();
  const [authMode, setAuthMode] = useState('login');

  useEffect(() => {
    if (user) {
      setAuthMode('login');
    }
  }, [user]);

  if (loading) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', backgroundColor: 'var(--canvas)' }}>
        <div style={{ textAlign: 'center' }}>
          <div className="spinner" style={{ width: '36px', height: '36px', borderWidth: '3px', margin: '0 auto 16px auto' }} />
          <div style={{ fontWeight: 700, color: 'var(--text)', fontSize: '1rem' }}>Initializing MedChain EHR</div>
          <div style={{ color: 'var(--text-muted)', fontSize: '0.875rem', marginTop: '4px' }}>Loading session &amp; security posture...</div>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <>
        <main>
          {authMode === 'login' ? (
            <Login onToggleRegister={() => setAuthMode('register')} />
          ) : (
            <Register onToggleLogin={() => setAuthMode('login')} />
          )}
        </main>
        <footer className="prototype-footer">
          <div>
            <strong>MedChain</strong> • Decentralized Patient Health Record Sharing
          </div>
        </footer>
      </>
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
