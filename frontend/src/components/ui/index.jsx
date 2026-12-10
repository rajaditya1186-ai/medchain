import React, { useEffect } from 'react';
import { X, AlertCircle, CheckCircle2, AlertTriangle, Info } from 'lucide-react';

export function AlertBanner({ variant = 'info', icon: CustomIcon, title, children, action, className = '', role = 'alert', id, style }) {
  const iconMap = {
    danger: AlertCircle,
    error: AlertCircle,
    warning: AlertTriangle,
    success: CheckCircle2,
    info: Info,
    teal: Info
  };
  const Icon = CustomIcon || iconMap[variant] || Info;
  const resolvedVariant = variant === 'error' ? 'danger' : variant;

  return (
    <div id={id} style={style} className={`alert alert-${resolvedVariant} ${className}`.trim()} role={role}>
      <Icon size={18} className="alert-icon" aria-hidden="true" />
      <div className="alert-content">
        {title && <div className="alert-title">{title}</div>}
        <div className="alert-message">{children}</div>
      </div>
      {action && <div className="alert-action">{action}</div>}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, action, iconTone = 'neutral', className = '', children }) {
  return (
    <div className={`empty-state ${className}`.trim()}>
      {Icon && (
        <div className={`icon-badge icon-badge-${iconTone} empty-state-icon`} aria-hidden="true">
          <Icon size={24} />
        </div>
      )}
      <h3 className="empty-state-title">{title}</h3>
      {description && <p className="empty-state-desc">{description}</p>}
      {action && <div className="empty-state-action">{action}</div>}
      {children}
    </div>
  );
}

export function SkeletonTable({ rows = 3 }) {
  return (
    <div className="card skeleton-container" aria-busy="true" aria-label="Loading records">
      {Array.from({ length: rows }).map((_, idx) => (
        <div key={idx} className="skeleton-row">
          <div className="skeleton-shimmer skeleton-cell-lg" />
          <div className="skeleton-shimmer skeleton-cell-md" />
          <div className="skeleton-shimmer skeleton-cell-sm" />
        </div>
      ))}
    </div>
  );
}

export function TabNav({ tabs, activeTab, onChange, className = '' }) {
  return (
    <div className={`tab-nav ${className}`.trim()} role="tablist">
      {tabs.map((tab) => {
        const Icon = tab.icon;
        const isActive = activeTab === tab.id;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(tab.id)}
            className={`tab-item ${isActive ? 'active' : ''}`}
          >
            {Icon && <Icon size={16} aria-hidden="true" />}
            <span>{tab.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function Modal({
  isOpen,
  onClose,
  title,
  subtitle,
  titleId,
  icon: Icon,
  iconTone = 'primary',
  maxWidth = '560px',
  closeLabel = 'Close dialog',
  headerVariant = 'default',
  footer,
  children,
  closeDisabled = false
}) {
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e) => {
      if (e.key === 'Escape' && !closeDisabled) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose, closeDisabled]);

  if (!isOpen) return null;

  return (
    <div
      className="modal-backdrop"
      onClick={() => {
        if (!closeDisabled) onClose();
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
    >
      <div
        className={`modal-card ${headerVariant === 'danger' ? 'modal-card-danger' : ''}`}
        style={{ maxWidth }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className={`modal-header ${headerVariant === 'danger' ? 'modal-header-danger' : ''}`}>
          <div className="modal-title-group">
            {Icon && (
              <div className={`icon-badge icon-badge-${iconTone}`} aria-hidden="true">
                <Icon size={20} />
              </div>
            )}
            <div>
              <h2 id={titleId} className="modal-heading">
                {title}
              </h2>
              {subtitle && <p className="modal-subtitle">{subtitle}</p>}
            </div>
          </div>
          <button
            type="button"
            className="btn-icon"
            onClick={() => {
              if (!closeDisabled) onClose();
            }}
            aria-label={closeLabel}
            disabled={closeDisabled}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-body">{children}</div>

        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmModal({
  isOpen,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'danger',
  busy = false
}) {
  const titleId = 'confirm-modal-heading';
  const confirmClass = variant === 'danger' ? 'btn btn-danger' : 'btn btn-primary';
  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      titleId={titleId}
      icon={AlertTriangle}
      iconTone={variant === 'danger' ? 'danger' : 'primary'}
      headerVariant={variant === 'danger' ? 'danger' : 'default'}
      maxWidth="460px"
      closeDisabled={busy}
      footer={
        <>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onClose}
            disabled={busy}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            className={confirmClass}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </>
      }
    >
      <p style={{ margin: 0, fontSize: '0.9375rem', color: 'var(--text)', lineHeight: 1.55 }}>
        {message}
      </p>
    </Modal>
  );
}
