import React from 'react';
import { useAuth } from '../context/AuthContext';
import { Shield, User, Stethoscope, Activity, Lock, Database, Link, Siren, LogOut, UserCheck } from 'lucide-react';

export default function Sidebar({ currentView, setCurrentView }) {
  const { user, logout } = useAuth();

  const role = user?.role || 'patient';

  const patientNav = [
    {
      id: 'patient',
      label: 'Patient Repository',
      icon: <User size={18} />
    },
    {
      id: 'profile',
      label: 'User Profile',
      icon: <UserCheck size={18} />
    },
    {
      id: 'telemetry',
      label: 'System Telemetry',
      icon: <Activity size={18} />
    }
  ];

  const doctorNav = [
    {
      id: 'doctor',
      label: 'Doctor Consultation',
      icon: <Stethoscope size={18} />
    },
    {
      id: 'profile',
      label: 'Doctor Profile',
      icon: <UserCheck size={18} />
    },
    {
      id: 'telemetry',
      label: 'System Telemetry',
      icon: <Activity size={18} />
    }
  ];

  const navItems = role === 'doctor' ? doctorNav : patientNav;

  return (
    <aside className="sidebar">
      <div className="sidebar-header">
        <div className="sidebar-logo">
          <Shield size={22} strokeWidth={2.5} />
        </div>
        <div>
          <div className="sidebar-brand-title">MedChain</div>
          <div className="sidebar-brand-sub">Clinical EHR Platform</div>
        </div>
      </div>

      <nav className="sidebar-nav">
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`sidebar-nav-item ${currentView === item.id ? 'active' : ''}`}
            onClick={() => {
              setCurrentView(item.id);
              if (item.id === 'profile' && typeof window !== 'undefined') {
                window.location.hash = '#profile';
              } else if (typeof window !== 'undefined' && window.location.hash === '#profile') {
                window.history.pushState(null, '', window.location.pathname);
              }
            }}
          >
            {item.icon}
            <span style={{ flex: 1 }}>{item.label}</span>
          </button>
        ))}
      </nav>

      {user && (
        <div
          className="sidebar-user-card"
          onClick={() => {
            setCurrentView('profile');
            if (typeof window !== 'undefined') window.location.hash = '#profile';
          }}
          style={{ cursor: 'pointer' }}
          title="Click to view & edit your profile"
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
            <div style={{ width: '36px', height: '36px', borderRadius: '50%', background: 'linear-gradient(135deg, var(--primary) 0%, #1D4ED8 100%)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 700, fontSize: '0.875rem', color: 'white', flexShrink: 0, boxShadow: '0 2px 6px rgba(0,0,0,0.2)' }}>
              {user.name ? user.name[0].toUpperCase() : 'U'}
            </div>
            <div style={{ overflow: 'hidden', flex: 1 }}>
              <div style={{ fontSize: '0.875rem', fontWeight: 600, color: '#FFFFFF', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }}>
                {user.name}
              </div>
              <div style={{ fontSize: '0.75rem', color: '#94A3B8', textOverflow: 'ellipsis', overflow: 'hidden', whiteSpace: 'nowrap' }}>
                {user.email}
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <span className={`badge ${user.role === 'doctor' ? 'badge-primary' : 'badge-teal'}`} style={{ textTransform: 'capitalize' }}>
              {user.role}
            </span>
            <button
              type="button"
              onClick={logout}
              className="btn btn-ghost"
              style={{ color: '#EF4444', padding: '4px 8px', fontSize: '0.75rem', gap: '4px' }}
              title="Sign Out"
            >
              <LogOut size={14} />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      )}

      <div className="sidebar-footer">
        <div style={{ fontSize: '0.6875rem', fontWeight: 700, textTransform: 'uppercase', color: '#64748B', letterSpacing: '0.05em', marginBottom: '8px' }}>
          Security Architecture
        </div>
        <div className="security-pillar-badge">
          <Lock size={12} color="var(--teal)" />
          <span>Client AES-256-GCM</span>
        </div>
        <div className="security-pillar-badge">
          <Database size={12} color="var(--primary)" />
          <span>IPFS Content Store</span>
        </div>
        <div className="security-pillar-badge">
          <Link size={12} color="var(--primary-navy)" />
          <span>Solidity Audit Ledger</span>
        </div>
        <div className="security-pillar-badge">
          <Siren size={12} color="var(--danger)" />
          <span>Groth16 ZKP ER Triage</span>
        </div>
      </div>
    </aside>
  );
}
