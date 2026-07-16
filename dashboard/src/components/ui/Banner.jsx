import React from 'react';
import { CircleCheck, CircleX, Info, TriangleAlert, X } from 'lucide-react';
import './Banner.css';

const ICONS = { success: CircleCheck, warning: TriangleAlert, danger: CircleX, info: Info };

export default function Banner({ variant = 'info', title, children, onDismiss }) {
  const Icon = ICONS[variant] || Info;
  return (
    <div className={`banner banner--${variant}`} role={variant === 'danger' ? 'alert' : 'status'}>
      <Icon className="banner__icon" aria-hidden="true" />
      <div className="banner__content">
        {title && <strong className="banner__title">{title}</strong>}
        <div className="banner__message">{children}</div>
      </div>
      {onDismiss && (
        <button type="button" className="banner__dismiss" onClick={onDismiss} aria-label="Dismiss message">
          <X aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
