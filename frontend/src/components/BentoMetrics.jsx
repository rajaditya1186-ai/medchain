import React from 'react';
import { FileText, Lock, Database, ShieldCheck } from 'lucide-react';

export default function BentoMetrics({ cards: customCards, metrics, loading = false }) {
  const cards = customCards || [
    {
      label: 'Health Records',
      value: metrics?.records ?? 0,
      sublabel: 'Client-side AES-256-GCM',
      icon: FileText,
      tone: 'primary'
    },
    {
      label: 'Cryptographic Packages',
      value: metrics?.packages ?? 0,
      sublabel: 'SHA-256 canonical bound',
      icon: Lock,
      tone: 'teal'
    },
    {
      label: 'Decentralized Pins',
      value: metrics?.ipfsPins ?? 0,
      sublabel: 'IPFS content-addressed',
      icon: Database,
      tone: 'navy'
    },
    {
      label: 'Access Grants',
      value: metrics?.grants ?? 0,
      sublabel: 'Time-bounded RSA envelopes',
      icon: ShieldCheck,
      tone: 'success'
    }
  ];

  return (
    <div className="bento-grid">
      {cards.map((card, idx) => {
        const Icon = card.icon || FileText;
        const tone = card.tone || 'primary';
        return (
          <div key={card.label || idx} className="bento-card">
            <div>
              <div className="bento-header">
                <span className="bento-label">{card.label}</span>
                <div className={`bento-icon-badge ${tone}`} aria-hidden="true">
                  <Icon size={18} />
                </div>
              </div>
              {loading ? (
                <div className="skeleton-shimmer" style={{ width: '80px', height: '34px', marginBottom: '8px' }} />
              ) : (
                <div className="bento-val tabular-nums">{card.value}</div>
              )}
            </div>
            <div className="bento-footer">
              <span className="bento-sub">{card.sublabel || card.sub}</span>
              {card.action && (
                <button
                  type="button"
                  onClick={card.action.onClick}
                  className={card.action.buttonClass || 'bento-action-link'}
                >
                  {card.action.text}
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
