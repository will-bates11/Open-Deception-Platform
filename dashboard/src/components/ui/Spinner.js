import React from 'react';
import './Spinner.css';

function Spinner({ size = 'md', className = '' }) {
  return (
    <div className={`spinner spinner--${size}${className ? ' ' + className : ''}`} role="status" aria-label="Loading">
      <span className="spinner__sr-only">Loading...</span>
    </div>
  );
}

export default Spinner;
