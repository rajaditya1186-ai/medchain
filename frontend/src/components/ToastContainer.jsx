import React from 'react';
import { CheckCircle2, AlertCircle, AlertTriangle, Info, X } from 'lucide-react';
import { useToast } from '../context/ToastContext';

export default function ToastContainer() {
  const { toasts, removeToast } = useToast();

  if (!toasts || toasts.length === 0) {
    return null;
  }

  const renderIcon = (type) => {
    switch (type) {
      case 'success':
        return <CheckCircle2 size={18} color="var(--success)" aria-hidden="true" />;
      case 'error':
        return <AlertCircle size={18} color="var(--danger)" aria-hidden="true" />;
      case 'warning':
        return <AlertTriangle size={18} color="var(--warning)" aria-hidden="true" />;
      default:
        return <Info size={18} color="var(--primary)" aria-hidden="true" />;
    }
  };

  return (
    <div className="toast-stack" aria-live="polite">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={`toast toast-${toast.type || 'info'}`}
          role={toast.type === 'error' ? 'alert' : 'status'}
        >
          {renderIcon(toast.type)}
          <span style={{ flex: 1, fontSize: '0.875rem' }}>{toast.message}</span>
          <button
            type="button"
            className="btn-icon"
            style={{ width: '26px', height: '26px', borderRadius: '50%' }}
            onClick={() => removeToast(toast.id)}
            aria-label="Dismiss notification"
          >
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      ))}
    </div>
  );
}
