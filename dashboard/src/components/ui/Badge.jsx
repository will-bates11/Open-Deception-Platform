import React from 'react';
import './Badge.css';

function Badge({ children, variant = 'info', className = '', icon }) {
  return (
    <span className={`badge badge--${variant}${className ? ' ' + className : ''}`}>
      {icon && <span className="badge__icon" aria-hidden="true">{icon}</span>}
      {children}
    </span>
  );
}

export default Badge;
