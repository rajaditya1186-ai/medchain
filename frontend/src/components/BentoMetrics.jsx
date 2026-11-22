import React from 'react';
import { FileText, Lock, Database, ShieldCheck } from 'lucide-react';

export default function BentoMetrics({ metrics, loading }) {
  const cards = [
    {
      label: 'Health Records',
      value: metrics?.records ?? 0,
      sub: 'Client-side AES-256-GCM',
      icon: <FileText size={18} />,
      variant: 'primary'
    },
    {
      label: 'Cryptographic Packages',
      value: metrics?.packages ?? 0,
      sub: 'SHA-256 canonical bound',
      icon: <Lock size={18} />,
      variant: 'teal'
    },
    {
      label: 'Decentralized Pins',
      value: metrics?.ipfsPins ?? 0,
      sub: 'IPFS content-addressed',
      icon: <Database size={18} />,
      variant: 'navy'
    },
    {
      label: 'Access Grants',
      value: metrics?.grants ?? 0,
      sub: 'Time-bounded RSA envelopes',
      icon: <ShieldCheck size={18} />,
      variant: 'success'
    }
  ];

  return (
    <div className="bento-grid">
      {cards.map((card, idx) => (
        <div key={idx} className="bento-card">
          <div className="bento-header">
            <span className="bento-label">{card.label}</span>
            <div className={`bento-icon-badge ${card.variant}`}>
              {card.icon}
            </div>
          </div>
          {loading ? (
            <div className="skeleton-shimmer" style={{ width: '80px', height: '36px', marginBottom: '8px' }} />
          ) : (
            <div className="bento-val tabular-nums">{card.value}</div>
          )}
          <div className="bento-sub">{card.sub}</div>
        </div>
      ))}
    </div>
  );
}
