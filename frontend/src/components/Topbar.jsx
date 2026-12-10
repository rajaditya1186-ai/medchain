import React from 'react';
import { RotateCw, Menu } from 'lucide-react';

export default function Topbar({
  currentView,
  healthStatus,
  checkingHealth,
  refreshHealth,
  pingLatency,
  onOpenTelemetry,
  onOpenMobileNav
}) {
  const getTitles = () => {
    switch (currentView) {
      case 'doctor':
        return {
          title: 'Clinician Portal & Consultation',
          subtitle: 'Zero-Knowledge and RSA Enveloped Clinical Records'
        };
      case 'profile':
        return {
          title: 'User Profile & Identity Management',
          subtitle: 'Manage personal details, clinical credentials, and cryptographic parameters'
        };
      case 'telemetry':
        return {
          title: 'System Diagnostics & Telemetry',
          subtitle: 'Real-time Runtime, Security Headers, and Health Metrics'
        };
      default:
        return {
          title: 'Patient Health Record Portal',
          subtitle: 'Decentralized Client-Encrypted Health Records'
        };
    }
  };

  const { title, subtitle } = getTitles();

  const isMongo = healthStatus?.database === 'mongodb';
  const isFallback = healthStatus?.database === 'in-memory-fallback';
  const isHealthy = healthStatus?.status === 'healthy';

  let pillClass = 'danger';
  let pillText = 'Backend Offline';
  let dotClass = 'danger';

  if (isHealthy) {
    if (isMongo) {
      pillClass = 'healthy';
      pillText = 'MongoDB Connected';
      dotClass = 'healthy';
    } else if (isFallback) {
      pillClass = 'warning';
      pillText = 'In-Memory DB Fallback';
      dotClass = 'warning';
    }
  }

  return (
    <header className="topbar">
      <div className="topbar-left">
        <button
          type="button"
          className="sidebar-mobile-toggle"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
        >
          <Menu size={20} aria-hidden="true" />
        </button>
        <div className="topbar-title-area">
          <h2 className="topbar-title">{title}</h2>
          <span className="topbar-subtitle">{subtitle}</span>
        </div>
      </div>

      <div className="topbar-actions">
        <button
          type="button"
          className={`telemetry-pill ${pillClass}`}
          onClick={onOpenTelemetry}
          title="Click to view detailed system telemetry"
        >
          <span className={`pulsing-dot ${dotClass}`} aria-hidden="true" />
          <span>{pillText}</span>
          {pingLatency !== null && pingLatency !== undefined && (
            <span className="tabular-nums" style={{ opacity: 0.85, fontSize: 'var(--text-xs)' }}>
              ({pingLatency}ms)
            </span>
          )}
        </button>

        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={refreshHealth}
          disabled={checkingHealth}
          aria-busy={checkingHealth ? 'true' : 'false'}
          aria-label="Refresh system health"
        >
          <RotateCw size={15} className={checkingHealth ? 'spin' : ''} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>
    </header>
  );
}
