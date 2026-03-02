import React, { useState, useEffect } from 'react';
import {
  LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer
} from 'recharts';
import './Dashboard.css';

// Generate mock time-series data for the last 24 hours
const generateConnectionData = () => {
  const data = [];
  const now = new Date();
  for (let i = 23; i >= 0; i--) {
    const time = new Date(now);
    time.setHours(now.getHours() - i, 0, 0, 0);
    data.push({
      time: time.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      connections: Math.floor(Math.random() * 40) + 5 + (i < 12 ? 15 : 0),
      ssh: Math.floor(Math.random() * 15) + 2,
      http: Math.floor(Math.random() * 20) + 3,
      ftp: Math.floor(Math.random() * 8) + 1,
    });
  }
  return data;
};

// Mock attack type distribution data
const attackTypeData = [
  { name: 'SSH Brute Force', value: 45, color: '#667eea' },
  { name: 'HTTP Scanning', value: 30, color: '#764ba2' },
  { name: 'FTP Probes', value: 15, color: '#f093fb' },
  { name: 'DNS Queries', value: 10, color: '#4facfe' },
];

const Dashboard = () => {
  const [stats, setStats] = useState({
    totalAssets: 0,
    runningAssets: 0,
    totalConnections: 0,
    recentAlerts: 0
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [connectionData] = useState(generateConnectionData);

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

    const interval = setInterval(fetchAssets, 30000);
    return () => clearInterval(interval);
  }, []); // Run once on mount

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
        <h1>Dashboard Overview</h1>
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

      <div className="charts-grid">
        <div className="chart-card">
          <h3 className="chart-title">Connections Over Time</h3>
          <ResponsiveContainer width="100%" height={300}>
            <LineChart data={connectionData}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
              <XAxis
                dataKey="time"
                tick={{ fill: 'var(--text-secondary)', fontSize: 12 }}
                interval={3}
              />
              <YAxis tick={{ fill: 'var(--text-secondary)', fontSize: 12 }} />
              <Tooltip
                contentStyle={{
                  backgroundColor: 'var(--bg-card)',
                  border: '1px solid var(--border-color)',
                  borderRadius: '8px',
                  color: 'var(--text-primary)',
                }}
              />
              <Legend />
              <Line
                type="monotone"
                dataKey="ssh"
                stroke="#667eea"
                strokeWidth={2}
                dot={false}
                name="SSH"
              />
              <Line
                type="monotone"
                dataKey="http"
                stroke="#764ba2"
                strokeWidth={2}
                dot={false}
                name="HTTP"
              />
              <Line
                type="monotone"
                dataKey="ftp"
                stroke="#f093fb"
                strokeWidth={2}
                dot={false}
                name="FTP"
              />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card">
          <h3 className="chart-title">Attack Types</h3>
          <ResponsiveContainer width="100%" height={300}>
            <PieChart>
              <Pie
                data={attackTypeData}
                cx="50%"
                cy="50%"
                outerRadius={100}
                dataKey="value"
                label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
              >
                {attackTypeData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: 'var(--bg-card)',
                  border: '1px solid var(--border-color)',
                  borderRadius: '8px',
                  color: 'var(--text-primary)',
                }}
              />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
