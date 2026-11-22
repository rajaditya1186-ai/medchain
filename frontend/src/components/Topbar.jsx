import React from 'react';
import { RotateCw, Activity, Server, AlertTriangle } from 'lucide-react';

export default function Topbar({
  currentView,
  healthStatus,
  checkingHealth,
  refreshHealth,
  pingLatency,
  onOpenTelemetry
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
      <div className="topbar-title-area">
        <h2 className="topbar-title">{title}</h2>
        <span className="topbar-subtitle">{subtitle}</span>
      </div>

      <div className="topbar-actions">
        <button
          type="button"
          className={`telemetry-pill ${pillClass}`}
          onClick={onOpenTelemetry}
          title="Click to view detailed system telemetry"
        >
          <span className={`pulsing-dot ${dotClass}`} />
          <span>{pillText}</span>
          {pingLatency !== null && pingLatency !== undefined && (
            <span style={{ opacity: 0.85, fontSize: '0.75rem' }} className="tabular-nums">
              ({pingLatency}ms)
            </span>
          )}
        </button>

        <button
          type="button"
          className="btn btn-secondary"
          onClick={refreshHealth}
          disabled={checkingHealth}
          aria-label="Refresh system health"
          style={{ padding: '8px 14px', height: '36px' }}
        >
          <RotateCw size={15} style={{ animation: checkingHealth ? 'spin 1s linear infinite' : 'none' }} />
          <span>Refresh</span>
        </button>
      </div>
    </header>
  );
}
