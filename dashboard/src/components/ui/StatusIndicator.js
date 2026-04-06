import React from 'react';
import './StatusIndicator.css';

function StatusIndicator({ status, label, className = '' }) {
  return (
    <span className={`status-indicator status-indicator--${status}${className ? ' ' + className : ''}`}>
      <span className="status-indicator__dot" aria-hidden="true" />
      <span className="status-indicator__label">{label}</span>
    </span>
  );
}

export default StatusIndicator;
