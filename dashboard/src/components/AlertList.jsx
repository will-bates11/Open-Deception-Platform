import React, { useState, useEffect, useCallback } from 'react';
import AlertDetail from './AlertDetail';
import { apiFetch } from '../utils/api';
import { getCollectionState } from '../utils/dataState';
import DataState from './ui/DataState';
import './AlertList.css';

// SVG icons for protocol types
const TypeIcon = ({ type }) => {
  const t = (type || '').toUpperCase();
  switch (t) {
    case 'SSH':
      return (
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
        </svg>
      );
    case 'HTTP':
    case 'HTTPS':
      return (
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <circle cx="12" cy="12" r="10"/>
          <line x1="2" y1="12" x2="22" y2="12"/>
          <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
        </svg>
      );
    case 'FTP':
      return (
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
        </svg>
      );
    case 'DNS':
      return (
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/>
          <rect x="2" y="14" width="20" height="8" rx="2" ry="2"/>
          <line x1="6" y1="6" x2="6.01" y2="6"/>
          <line x1="6" y1="18" x2="6.01" y2="18"/>
        </svg>
      );
    case 'SMTP':
      return (
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/>
          <polyline points="22,6 12,13 2,6"/>
        </svg>
      );
    default:
      return (
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
          <line x1="12" y1="9" x2="12" y2="13"/>
          <line x1="12" y1="17" x2="12.01" y2="17"/>
        </svg>
      );
  }
};

const SEVERITY_LEVELS = ['all', 'high', 'medium', 'low'];

const AlertList = () => {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [severityFilter, setSeverityFilter] = useState('all');

  const fetchAlerts = useCallback(async () => {
    setRefreshing(true);
    try {
      const result = await apiFetch('/alerts?limit=50');
      const alertData = (result.data && result.data.alerts) || [];
      setAlerts(alertData);
      setError(null);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 10000);
    return () => clearInterval(interval);
  }, [fetchAlerts]);

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'high': return '#f44336';
      case 'medium': return '#ff9800';
      case 'low': return '#4caf50';
      default: return '#9e9e9e';
    }
  };

  const formatTimestamp = (timestamp) => {
    const date = new Date(timestamp);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMins / 60);
    const diffDays = Math.floor(diffHours / 24);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    return `${diffDays}d ago`;
  };

  const getAlertMessage = (alert) => {
    if (alert.message) return alert.message;
    const eventType = (alert.event_type || 'unknown').replace(/_/g, ' ');
    const source = alert.source_ip ? ` from ${alert.source_ip}` : '';
    return `${eventType}${source}`;
  };

  const filteredAlerts = severityFilter === 'all'
    ? alerts
    : alerts.filter((a) => a.severity === severityFilter);
  const dataState = getCollectionState({ loading, error, hasData: alerts.length > 0 });
  const canRenderAlerts = ['ready', 'partial'].includes(dataState.kind);
  const countLabel = ['ready', 'partial', 'empty'].includes(dataState.kind)
    ? `${alerts.length} alerts`
    : 'Unavailable';

  return (
    <>
      <div className="alert-list">
        <div className="alert-header">
          <h3>Recent Alerts</h3>
          <div className="alert-count" data-state={dataState.kind}>{countLabel}</div>
        </div>

        {dataState.kind === 'partial' && (
          <DataState state={dataState} onRetry={fetchAlerts} compact />
        )}

        {!canRenderAlerts ? (
          <DataState
            state={dataState}
            onRetry={fetchAlerts}
            emptyTitle="No alerts recorded"
            emptyDescription="The platform is online and no honeypot events have been recorded yet."
          />
        ) : (
          <>
          <div className="severity-filters" role="group" aria-label="Filter by severity">
          {SEVERITY_LEVELS.map((level) => (
            <button
              key={level}
              className={`severity-filter-btn${severityFilter === level ? ' active' : ''}${level !== 'all' ? ` sev-${level}` : ''}`}
              onClick={() => setSeverityFilter(level)}
              aria-pressed={severityFilter === level}
            >
              {level.charAt(0).toUpperCase() + level.slice(1)}
            </button>
          ))}
          </div>

          {filteredAlerts.length === 0 ? (
          <div className="no-alerts">
            <div className="no-alerts-icon">
              <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              </svg>
            </div>
            <div>{alerts.length > 0 ? 'No alerts match this filter' : 'No alerts available'}</div>
            <div className="no-alerts-subtitle">Your honeypots are monitoring for threats</div>
          </div>
        ) : (
          <div className="alerts-container">
            {filteredAlerts.map((alert) => (
              <div
                key={alert.id}
                className="alert-item alert-item-clickable"
                onClick={() => setSelectedAlert(alert)}
                role="button"
                tabIndex={0}
                aria-label={`View details for ${getAlertMessage(alert)}`}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedAlert(alert);
                  }
                }}
              >
                <div className="alert-icon">
                  <TypeIcon type={alert.honeypot_type || alert.type} />
                </div>

                <div className="alert-content">
                  <div className="alert-main">
                    <div className="alert-message">{getAlertMessage(alert)}</div>
                    <div
                      className="alert-severity"
                      style={{ color: getSeverityColor(alert.severity) }}
                    >
                      {(alert.severity || 'unknown').toUpperCase()}
                    </div>
                  </div>

                  <div className="alert-meta">
                    <span className="alert-type">
                      {(alert.honeypot_type || alert.type || '').toUpperCase()}
                    </span>
                    <span className="alert-ip">{alert.source_ip}</span>
                    <span className="alert-time">{formatTimestamp(alert.timestamp)}</span>
                  </div>
                </div>

                <div className="alert-chevron" aria-hidden="true">
                  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2">
                    <polyline points="9 18 15 12 9 6"/>
                  </svg>
                </div>
              </div>
            ))}
          </div>
          )}
          </>
        )}

        <div className="alert-footer">
          <button className="view-all-btn" onClick={fetchAlerts} disabled={refreshing}>
            {refreshing ? 'Refreshing...' : 'Refresh Alerts'}
          </button>
        </div>
      </div>

      <AlertDetail
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
      />
    </>
  );
};

export default AlertList;
