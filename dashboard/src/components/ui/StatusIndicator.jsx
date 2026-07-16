import React from 'react';
import { CircleCheck, CircleMinus, CircleX, TriangleAlert } from 'lucide-react';
import './StatusIndicator.css';

const STATUS_ICONS = {
  online: CircleCheck,
  offline: CircleMinus,
  warning: TriangleAlert,
  error: CircleX,
};

function StatusIndicator({ status, label, className = '' }) {
  const Icon = STATUS_ICONS[status] || CircleMinus;
  return (
    <span className={`status-indicator status-indicator--${status}${className ? ' ' + className : ''}`}>
      <Icon className="status-indicator__icon" aria-hidden="true" />
      <span className="status-indicator__label">{label}</span>
    </span>
  );
}

export default StatusIndicator;
