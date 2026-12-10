import React from 'react';
import { useAuth } from '../context/AuthContext';
import { Shield, User, Stethoscope, Activity, Lock, Database, Link, Siren, LogOut, UserCheck, X } from 'lucide-react';

export default function Sidebar({ currentView, setCurrentView, mobileOpen = false, onCloseMobile }) {
  const { user, logout } = useAuth();

  const role = user?.role || 'patient';

  const patientNav = [
    {
      id: 'patient',
      label: 'Patient Repository',
      icon: <User size={18} aria-hidden="true" />
    },
    {
      id: 'profile',
      label: 'User Profile',
      icon: <UserCheck size={18} aria-hidden="true" />
    },
    {
      id: 'telemetry',
      label: 'System Telemetry',
      icon: <Activity size={18} aria-hidden="true" />
    }
  ];

  const doctorNav = [
    {
      id: 'doctor',
      label: 'Doctor Consultation',
      icon: <Stethoscope size={18} aria-hidden="true" />
    },
    {
      id: 'profile',
      label: 'Doctor Profile',
      icon: <UserCheck size={18} aria-hidden="true" />
    },
    {
      id: 'telemetry',
      label: 'System Telemetry',
      icon: <Activity size={18} aria-hidden="true" />
    }
  ];

  const navItems = role === 'doctor' ? doctorNav : patientNav;

  const navigateTo = (viewId) => {
    setCurrentView(viewId);
    if (viewId === 'profile' && typeof window !== 'undefined') {
      window.location.hash = '#profile';
    } else if (typeof window !== 'undefined' && window.location.hash === '#profile') {
      window.history.pushState(null, '', window.location.pathname);
    }
    if (onCloseMobile) {
      onCloseMobile();
    }
  };

  return (
    <>
      <div
        className={`sidebar-backdrop ${mobileOpen ? 'mobile-open' : ''}`}
        onClick={() => onCloseMobile && onCloseMobile()}
        aria-hidden="true"
      />

      <aside className={`sidebar ${mobileOpen ? 'mobile-open' : ''}`} aria-label="Primary navigation">
        <div className="sidebar-header">
          <div className="sidebar-brand-wrap">
            <div className="sidebar-logo" aria-hidden="true">
              <Shield size={22} strokeWidth={2.5} />
            </div>
            <div>
              <div className="sidebar-brand-title">MedChain</div>
              <div className="sidebar-brand-sub">Clinical EHR Platform</div>
            </div>
          </div>
          {onCloseMobile && (
            <button
              type="button"
              className="sidebar-close-btn"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
            >
              <X size={18} aria-hidden="true" />
            </button>
          )}
        </div>

        <nav className="sidebar-nav" aria-label="Portal sections">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`sidebar-nav-item ${currentView === item.id ? 'active' : ''}`}
              aria-current={currentView === item.id ? 'page' : undefined}
              onClick={() => navigateTo(item.id)}
            >
              {item.icon}
              <span style={{ flex: 1 }}>{item.label}</span>
            </button>
          ))}
        </nav>

        {user && (
          <div className="sidebar-user-card">
            <div
              className="sidebar-user-row"
              role="button"
              tabIndex={0}
              onClick={() => navigateTo('profile')}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  navigateTo('profile');
                }
              }}
              title="Open your user profile"
            >
              <div className="sidebar-avatar" aria-hidden="true">
                {user.name ? user.name[0].toUpperCase() : 'U'}
              </div>
              <div className="sidebar-user-meta">
                <div className="sidebar-user-name">{user.name}</div>
                <div className="sidebar-user-email">{user.email}</div>
              </div>
            </div>
            <div className="sidebar-user-actions">
              <span className={`badge ${user.role === 'doctor' ? 'badge-primary' : 'badge-teal'}`} style={{ textTransform: 'capitalize' }}>
                {user.role}
              </span>
              <button
                type="button"
                onClick={() => {
                  if (onCloseMobile) onCloseMobile();
                  logout();
                }}
                className="btn sidebar-signout-btn"
                title="Sign Out"
              >
                <LogOut size={14} aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            </div>
          </div>
        )}

        <div className="sidebar-footer">
          <div className="sidebar-footer-title">Security Architecture</div>
          <div className="security-pillar-badge">
            <Lock size={12} color="var(--teal)" aria-hidden="true" />
            <span>Client AES-256-GCM</span>
          </div>
          <div className="security-pillar-badge">
            <Database size={12} color="var(--primary)" aria-hidden="true" />
            <span>IPFS Content Store</span>
          </div>
          <div className="security-pillar-badge">
            <Link size={12} color="var(--text-muted)" aria-hidden="true" />
            <span>Solidity Audit Ledger</span>
          </div>
          <div className="security-pillar-badge">
            <Siren size={12} color="var(--danger)" aria-hidden="true" />
            <span>Groth16 ZKP ER Triage</span>
          </div>
        </div>
      </aside>
    </>
  );
}
