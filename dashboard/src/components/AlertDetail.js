import React, { useEffect } from 'react';
import './AlertDetail.css';

// Render attacker-controlled values as plain text only, preventing any HTML
// interpretation. JSX {} expressions already use textContent semantics; this
// helper makes the intent explicit for fields that originate from external data.
const safeText = (val) => (val == null ? 'N/A' : String(val));

const AlertDetail = ({ alert, onClose }) => {
  useEffect(() => {
    if (!alert) return;
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [alert, onClose]);

  if (!alert) return null;

  const copyToClipboard = () => {
    const lines = [
      `Type: ${alert.honeypot_type || alert.type || 'N/A'}`,
      `Severity: ${alert.severity || 'N/A'}`,
      `Source IP: ${alert.source_ip || 'N/A'}`,
      `Timestamp: ${alert.timestamp ? new Date(alert.timestamp).toLocaleString() : 'N/A'}`,
      `Protocol: ${alert.protocol || alert.honeypot_type || 'N/A'}`,
      `Event Type: ${(alert.event_type || 'N/A').replace(/_/g, ' ')}`,
      `Message: ${alert.message || 'N/A'}`,
      `Port: ${alert.port || 'N/A'}`,
    ];
    if (alert.data) {
      lines.push(`Payload: ${typeof alert.data === 'object' ? JSON.stringify(alert.data, null, 2) : alert.data}`);
    }
    const text = lines.join('\n');
    if (navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
    } else {
      fallbackCopy(text);
    }
  };

  const fallbackCopy = (text) => {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
  };

  const getSeverityClass = (severity) => {
    switch (severity) {
      case 'high': return 'ad-severity-high';
      case 'medium': return 'ad-severity-medium';
      case 'low': return 'ad-severity-low';
      default: return 'ad-severity-unknown';
    }
  };

  return (
    <>
      <div
        className="alert-detail-backdrop"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        className="alert-detail-panel"
        role="dialog"
        aria-label="Alert Details"
        aria-modal="true"
      >
        <div className="alert-detail-header">
          <h2 className="alert-detail-title">Alert Details</h2>
          <button
            className="alert-detail-close"
            onClick={onClose}
            aria-label="Close alert details"
          >
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18"/>
              <line x1="6" y1="6" x2="18" y2="18"/>
            </svg>
          </button>
        </div>

        <div className="alert-detail-body">
          <div className="alert-detail-field">
            <span className="alert-detail-label">Severity</span>
            <span className={`alert-detail-severity ${getSeverityClass(alert.severity)}`}>
              {(alert.severity || 'unknown').toUpperCase()}
            </span>
          </div>

          <div className="alert-detail-field">
            <span className="alert-detail-label">Type</span>
            <span className="alert-detail-value">
              {(alert.honeypot_type || alert.type || 'N/A').toUpperCase()}
            </span>
          </div>

          <div className="alert-detail-field">
            <span className="alert-detail-label">Event Type</span>
            <span className="alert-detail-value">
              {(alert.event_type || 'N/A').replace(/_/g, ' ')}
            </span>
          </div>

          <div className="alert-detail-field">
            <span className="alert-detail-label">Source IP</span>
            <span className="alert-detail-value alert-detail-mono">
              {safeText(alert.source_ip)}
            </span>
          </div>

          <div className="alert-detail-field">
            <span className="alert-detail-label">Timestamp</span>
            <span className="alert-detail-value">
              {alert.timestamp ? new Date(alert.timestamp).toLocaleString() : 'N/A'}
            </span>
          </div>

          <div className="alert-detail-field">
            <span className="alert-detail-label">Protocol</span>
            <span className="alert-detail-value">
              {(alert.protocol || alert.honeypot_type || 'N/A').toUpperCase()}
            </span>
          </div>

          {alert.port && (
            <div className="alert-detail-field">
              <span className="alert-detail-label">Port</span>
              <span className="alert-detail-value alert-detail-mono">{alert.port}</span>
            </div>
          )}

          {(alert.message || alert.event_type) && (
            <div className="alert-detail-field">
              <span className="alert-detail-label">Message</span>
              <pre className="alert-detail-payload">
                {safeText(alert.message || (alert.event_type || '').replace(/_/g, ' '))}
              </pre>
            </div>
          )}

          {alert.data && (
            <div className="alert-detail-field">
              <span className="alert-detail-label">Raw Payload</span>
              <pre className="alert-detail-payload">
                {safeText(
                  typeof alert.data === 'object'
                    ? JSON.stringify(alert.data, null, 2)
                    : alert.data
                )}
              </pre>
            </div>
          )}
        </div>

        <div className="alert-detail-footer">
          <button className="alert-detail-copy-btn" onClick={copyToClipboard}>
            Copy to Clipboard
          </button>
        </div>
      </aside>
    </>
  );
};

export default AlertDetail;
