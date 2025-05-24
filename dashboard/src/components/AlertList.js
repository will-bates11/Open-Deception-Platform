import React, { useState, useEffect } from 'react';
import './AlertList.css';

const AlertList = ({ apiBase }) => {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchAlerts = async () => {
    try {
      // For now, we'll use mock data since the API doesn't have alerts endpoint yet
      // In a real implementation, this would fetch from ${apiBase}/alerts
      
      // Mock alerts with realistic data
      const mockAlerts = [
        {
          id: 1,
          type: 'SSH',
          severity: 'high',
          message: 'Multiple failed login attempts from 192.168.1.100',
          timestamp: new Date(Date.now() - 5 * 60 * 1000).toISOString(),
          source_ip: '192.168.1.100',
          honeypot_id: 'ssh-001'
        },
        {
          id: 2,
          type: 'HTTP',
          severity: 'medium',
          message: 'Suspicious SQL injection attempt detected',
          timestamp: new Date(Date.now() - 15 * 60 * 1000).toISOString(),
          source_ip: '10.0.0.50',
          honeypot_id: 'http-001'
        },
        {
          id: 3,
          type: 'FTP',
          severity: 'low',
          message: 'Anonymous login attempt',
          timestamp: new Date(Date.now() - 30 * 60 * 1000).toISOString(),
          source_ip: '172.16.0.25',
          honeypot_id: 'ftp-001'
        },
        {
          id: 4,
          type: 'HTTP',
          severity: 'high',
          message: 'Directory traversal attack detected',
          timestamp: new Date(Date.now() - 45 * 60 * 1000).toISOString(),
          source_ip: '203.0.113.42',
          honeypot_id: 'http-002'
        },
        {
          id: 5,
          type: 'SSH',
          severity: 'medium',
          message: 'Brute force attack detected',
          timestamp: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
          source_ip: '198.51.100.15',
          honeypot_id: 'ssh-002'
        }
      ];

      setAlerts(mockAlerts);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
    
    // Refresh alerts every 30 seconds
    const interval = setInterval(fetchAlerts, 30000);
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
    switch (type) {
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
          <div>No alerts detected</div>
          <div className="no-alerts-subtitle">Your honeypots are monitoring for threats</div>
        </div>
      ) : (
        <div className="alerts-container">
          {alerts.map(alert => (
            <div key={alert.id} className="alert-item">
              <div className="alert-icon">
                {getTypeIcon(alert.type)}
              </div>
              
              <div className="alert-content">
                <div className="alert-main">
                  <div className="alert-message">{alert.message}</div>
                  <div 
                    className="alert-severity"
                    style={{ color: getSeverityColor(alert.severity) }}
                  >
                    {alert.severity.toUpperCase()}
                  </div>
                </div>
                
                <div className="alert-meta">
                  <span className="alert-type">{alert.type}</span>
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