import React, { useState, useEffect } from 'react';
import { useTheme } from '../ThemeContext';
import { API_BASE_URL } from '../utils/config';
import './SettingsPage.css';
import { getRefreshSeconds, setRefreshSeconds } from '../utils/refreshPreference';
import { discardBody } from '../utils/http';

const API_BASE = API_BASE_URL;

const SettingsPage = () => {
  const { theme, toggleTheme } = useTheme();
  const [connectionStatus, setConnectionStatus] = useState('checking');
  const [refreshInterval, setRefreshInterval] = useState(() => String(getRefreshSeconds()));

  useEffect(() => {
    document.title = 'Settings | Open Deception Platform';
  }, []);

  useEffect(() => {
    checkConnection();
  }, []);

  useEffect(() => {
    // Stores the preference and notifies every view that is polling.
    setRefreshSeconds(refreshInterval);
  }, [refreshInterval]);

  const checkConnection = async () => {
    setConnectionStatus('checking');
    try {
      const response = await fetch(`${API_BASE}/health`, {
        signal: AbortSignal.timeout(5000),
      });
      discardBody(response);
      if (response.ok) {
        setConnectionStatus('connected');
      } else {
        setConnectionStatus('error');
      }
    } catch {
      setConnectionStatus('disconnected');
    }
  };

  const getStatusIndicator = () => {
    switch (connectionStatus) {
      case 'connected':
        return { color: '#4CAF50', label: 'Connected' };
      case 'disconnected':
        return { color: '#f44336', label: 'Disconnected' };
      case 'error':
        return { color: '#ff9800', label: 'Error' };
      case 'checking':
      default:
        return { color: '#9e9e9e', label: 'Checking...' };
    }
  };

  const status = getStatusIndicator();

  return (
    <div className="page-container">
      <div className="settings-page">
        {/* Platform Status Section */}
        <div className="settings-section">
          <h2 className="section-title">Platform Status</h2>
          <div className="settings-card">
            <div className="setting-row">
              <span className="setting-label">API URL</span>
              <span className="setting-value mono">{API_BASE}</span>
            </div>
            <div className="setting-row">
              <span className="setting-label">Connection Status</span>
              <span className="setting-value">
                <span
                  className="status-dot"
                  style={{ backgroundColor: status.color }}
                ></span>
                {status.label}
                <button className="retry-connection-btn" onClick={checkConnection}>
                  Retry
                </button>
              </span>
            </div>
          </div>
        </div>

        {/* Appearance Section */}
        <div className="settings-section">
          <h2 className="section-title">Appearance</h2>
          <div className="settings-card">
            <div className="setting-row">
              <span className="setting-label">Dark Mode</span>
              <span className="setting-value">
                <label className="toggle-switch">
                  <input
                    type="checkbox"
                    aria-label="Dark mode"
                    checked={theme === 'dark'}
                    onChange={toggleTheme}
                  />
                  <span className="toggle-slider"></span>
                </label>
                <span className="toggle-label">{theme === 'dark' ? 'On' : 'Off'}</span>
              </span>
            </div>
          </div>
        </div>

        {/* Data Refresh Section */}
        <div className="settings-section">
          <h2 className="section-title">Data Refresh</h2>
          <div className="settings-card">
            <div className="setting-row">
              <span className="setting-label">Refresh Interval</span>
              <span className="setting-value">
                <select
                  className="interval-select"
                  aria-label="Refresh interval"
                  value={refreshInterval}
                  onChange={(e) => setRefreshInterval(e.target.value)}
                >
                  <option value="10">10 seconds</option>
                  <option value="30">30 seconds</option>
                  <option value="60">60 seconds</option>
                </select>
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default SettingsPage;
