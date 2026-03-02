import React, { useState, useEffect } from 'react';
import './AlertList.css';

const AlertList = ({ apiBase }) => {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchAlerts = async () => {
    try {
      const response = await fetch(`${apiBase}/alerts?limit=50`);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const result = await response.json();
      const alertData = (result.data && result.data.alerts) || [];
      setAlerts(alertData);
      setError(null);
    } catch (err) {
      // On fetch failure, show empty state instead of mock data
      setAlerts([]);
      setError(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();

    // Refresh alerts every 10 seconds for more responsive updates
    const interval = setInterval(fetchAlerts, 10000);
    return () => clearInterval(interval);
  }, [apiBase]);

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'high': return '#f44336';
      case 'medium': return '#ff9800';
      case 'low': return '#4caf50';
      default: return '#9e9e9e';
    }
  };

  const getTypeIcon = (type) => {
    const upperType = (type || '').toUpperCase();
    switch (upperType) {
      case 'SSH': return '🔐';
      case 'HTTP': return '🌐';
      case 'FTP': return '📁';
      case 'DNS': return '🌍';
      default: return '⚠️';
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
    // Use event_type and data to construct a readable message
    if (alert.message) return alert.message;
    const eventType = (alert.event_type || 'unknown').replace(/_/g, ' ');
    const source = alert.source_ip ? ` from ${alert.source_ip}` : '';
    return `${eventType}${source}`;
  };

  if (loading) {
    return (
      <div className="alert-list">
        <div className="alert-header">
          <h3>Recent Alerts</h3>
        </div>
        <div className="loading">Loading alerts...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="alert-list">
        <div className="alert-header">
          <h3>Recent Alerts</h3>
        </div>
        <div className="error">Error loading alerts: {error}</div>
      </div>
    );
  }

  return (
    <div className="alert-list">
      <div className="alert-header">
        <h3>Recent Alerts</h3>
        <div className="alert-count">{alerts.length} alerts</div>
      </div>

      {alerts.length === 0 ? (
        <div className="no-alerts">
          <div className="no-alerts-icon">🛡️</div>
          <div>No alerts available</div>
          <div className="no-alerts-subtitle">Your honeypots are monitoring for threats</div>
        </div>
      ) : (
        <div className="alerts-container">
          {alerts.map(alert => (
            <div key={alert.id} className="alert-item">
              <div className="alert-icon">
                {getTypeIcon(alert.honeypot_type || alert.type)}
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
                  <span className="alert-type">{(alert.honeypot_type || alert.type || '').toUpperCase()}</span>
                  <span className="alert-ip">{alert.source_ip}</span>
                  <span className="alert-time">{formatTimestamp(alert.timestamp)}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="alert-footer">
        <button className="view-all-btn" onClick={fetchAlerts}>
          Refresh Alerts
        </button>
      </div>
    </div>
  );
};

export default AlertList;
