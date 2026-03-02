import React, { useState, useEffect } from 'react';
import AlertList from './AlertList';
import AssetManager from './AssetManager';
import './Dashboard.css';

const Dashboard = () => {
  const [assets, setAssets] = useState([]);
  const [stats, setStats] = useState({
    totalAssets: 0,
    runningAssets: 0,
    totalConnections: 0,
    recentAlerts: 0
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:5000';

  const getAuthHeaders = () => {
    const headers = {};
    const token = localStorage.getItem('auth_token');
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    return headers;
  };

  const fetchAssets = async () => {
    try {
      const response = await fetch(`${API_BASE}/assets`, {
        headers: getAuthHeaders(),
      });
      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }
      const result = await response.json();
      
      if (result.success && result.data) {
        let assetList = [];
        if (Array.isArray(result.data.assets)) {
          assetList = result.data.assets;
        } else if (result.data.assets_by_id && typeof result.data.assets_by_id === 'object') {
          assetList = Object.values(result.data.assets_by_id);
        } else if (!Array.isArray(result.data) && typeof result.data === 'object') {
          assetList = Object.values(result.data);
        }
        setAssets(assetList);
        
        // Calculate stats
        const runningCount = assetList.filter(asset => asset.status === 'running').length;
        setStats({
          totalAssets: assetList.length,
          runningAssets: runningCount,
          totalConnections: assetList.reduce((sum, asset) => sum + (asset.connections || 0), 0),
          recentAlerts: assetList.reduce((sum, asset) => sum + (asset.alerts || 0), 0)
        });
      }
    } catch (error) {
      console.error('Error fetching assets:', error);
      setError(error.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAssets();
    
    // Refresh data every 30 seconds
    const interval = setInterval(fetchAssets, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleAssetUpdate = () => {
    fetchAssets();
  };

  if (loading) {
    return (
      <div className="dashboard">
        <div className="loading">Loading dashboard...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="dashboard">
        <div className="error">Error loading dashboard: {error}</div>
        <button onClick={fetchAssets} className="retry-btn">Retry</button>
      </div>
    );
  }

  return (
    <div className="dashboard">
      <header className="dashboard-header">
        <h1>Open Deception Platform</h1>
        <div className="last-updated">
          Last updated: {new Date().toLocaleTimeString()}
        </div>
      </header>

      <div className="stats-grid">
        <div className="stat-card">
          <h3>Total Assets</h3>
          <div className="stat-value">{stats.totalAssets}</div>
        </div>
        <div className="stat-card">
          <h3>Running Assets</h3>
          <div className="stat-value running">{stats.runningAssets}</div>
        </div>
        <div className="stat-card">
          <h3>Total Connections</h3>
          <div className="stat-value">{stats.totalConnections}</div>
        </div>
        <div className="stat-card">
          <h3>Recent Alerts</h3>
          <div className="stat-value alerts">{stats.recentAlerts}</div>
        </div>
      </div>

      <div className="dashboard-content">
        <div className="left-panel">
          <AssetManager 
            assets={assets} 
            onAssetUpdate={handleAssetUpdate}
            apiBase={API_BASE}
          />
        </div>
        
        <div className="right-panel">
          <AlertList apiBase={API_BASE} />
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
