import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer
} from 'recharts';
import SourceIPTable from './SourceIPTable';
import CredentialTable from './CredentialTable';
import useAssets from '../hooks/useAssets';
import { API_BASE_URL } from '../utils/config';
import './Dashboard.css';

// Color palette for honeypot types in line chart
const HONEYPOT_COLORS = {
  ssh: '#667eea',
  http: '#764ba2',
  ftp: '#f093fb',
  dns: '#4facfe',
  smtp: '#43e97b',
  telnet: '#fa709a',
};

// Color palette for attack type distribution in pie chart
const ATTACK_TYPE_PALETTE = [
  '#667eea', '#764ba2', '#f093fb', '#4facfe',
  '#43e97b', '#fa709a', '#f5576c', '#fad0c4',
  '#a18cd1', '#fbc2eb',
];

// Time range options in milliseconds
const TIME_RANGES = {
  '1h': 3600000,
  '6h': 21600000,
  '24h': 86400000,
  '7d': 604800000,
  '30d': 2592000000,
};

const TIME_RANGE_LABELS = ['1h', '6h', '24h', '7d', '30d'];

// Build empty 24-hour time-series skeleton
const buildEmptyTimeSeries = () => {
  const data = [];
  const now = new Date();
  for (let i = 23; i >= 0; i--) {
    const time = new Date(now);
    time.setHours(now.getHours() - i, 0, 0, 0);
    data.push({
      time: time.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      hourKey: `${time.getFullYear()}-${time.getMonth()}-${time.getDate()}-${time.getHours()}`,
    });
  }
  return data;
};

// Process alerts into time-series data grouped by hour and honeypot_type
const processTimeSeriesData = (alerts) => {
  const timeSeries = buildEmptyTimeSeries();
  const hourMap = {};
  timeSeries.forEach(entry => {
    hourMap[entry.hourKey] = entry;
  });
  alerts.forEach(alert => {
    const ts = new Date(alert.timestamp);
    const hourKey = `${ts.getFullYear()}-${ts.getMonth()}-${ts.getDate()}-${ts.getHours()}`;
    const bucket = hourMap[hourKey];
    if (bucket) {
      const htype = (alert.honeypot_type || 'other').toLowerCase();
      bucket[htype] = (bucket[htype] || 0) + 1;
    }
  });
  return timeSeries.map(({ hourKey, ...rest }) => rest);
};

// Process alerts into attack-type distribution for pie chart
const processAttackTypeData = (alerts) => {
  const counts = {};
  alerts.forEach(alert => {
    const eventType = alert.event_type || 'unknown';
    counts[eventType] = (counts[eventType] || 0) + 1;
  });
  return Object.entries(counts)
    .map(([name, value]) => ({ name: name.replace(/_/g, ' '), value }))
    .sort((a, b) => b.value - a.value)
    .map((entry, index) => ({
      ...entry,
      color: ATTACK_TYPE_PALETTE[index % ATTACK_TYPE_PALETTE.length],
    }));
};

// Discover which honeypot types are present in alert data
const discoverHoneypotTypes = (alerts) => {
  const types = new Set();
  alerts.forEach(alert => {
    const htype = (alert.honeypot_type || 'other').toLowerCase();
    types.add(htype);
  });
  return Array.from(types).sort();
};

const getAuthHeaders = () => {
  const token = localStorage.getItem('auth_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
};

const API_BASE = API_BASE_URL;

const Dashboard = ({ role }) => {
  const [connectionData, setConnectionData] = useState([]);
  const [attackTypeData, setAttackTypeData] = useState([]);
  const [honeypotTypes, setHoneypotTypes] = useState([]);
  const [chartError, setChartError] = useState(null);
  const [timeRange, setTimeRange] = useState('24h');

  // Analytics table expansion state
  const [sourcesExpanded, setSourcesExpanded] = useState(false);
  const [credentialsExpanded, setCredentialsExpanded] = useState(false);

  // Use shared assets hook
  const { assets, loading, error } = useAssets(30000);

  const stats = useMemo(() => ({
    totalAssets: assets.length,
    runningAssets: assets.filter(a => a.status === 'running').length,
    totalConnections: assets.reduce((sum, a) => sum + (a.connections || 0), 0),
    recentAlerts: assets.reduce((sum, a) => sum + (a.alerts || 0), 0),
  }), [assets]);

  const timeFrom = new Date(Date.now() - TIME_RANGES[timeRange]).toISOString();

  const fetchAlerts = useCallback(async () => {
    try {
      const currentTimeFrom = new Date(Date.now() - TIME_RANGES[timeRange]).toISOString();
      const response = await fetch(
        `${API_BASE}/alerts?limit=200&time_from=${currentTimeFrom}`,
        { headers: getAuthHeaders() }
      );
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const result = await response.json();
      const alerts = (result.data && result.data.alerts) || [];

      setConnectionData(processTimeSeriesData(alerts));
      setAttackTypeData(processAttackTypeData(alerts));
      setHoneypotTypes(discoverHoneypotTypes(alerts));
      setChartError(null);
    } catch (err) {
      console.error('Error fetching alerts:', err);
      setChartError('No data available');
      setConnectionData(buildEmptyTimeSeries().map(({ hourKey, ...rest }) => rest));
      setAttackTypeData([]);
      setHoneypotTypes([]);
    }
  }, [timeRange]);

  useEffect(() => {
    fetchAlerts();
    const alertsInterval = setInterval(fetchAlerts, 30000);
    return () => clearInterval(alertsInterval);
  }, [fetchAlerts]);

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
      </div>
    );
  }

  return (
    <div className="dashboard">
      {/* Header */}
      <header className="dashboard-header">
        <h1>Dashboard Overview</h1>
        <div className="last-updated">
          Last updated: {new Date().toLocaleTimeString()}
        </div>
      </header>

      {/* Time range selector */}
      <div className="time-range-selector">
        <span className="time-range-label">Time Range:</span>
        <div className="time-range-buttons">
          {TIME_RANGE_LABELS.map((label) => (
            <button
              key={label}
              className={`time-range-btn${timeRange === label ? ' active' : ''}`}
              onClick={() => setTimeRange(label)}
              aria-pressed={timeRange === label}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Stats row */}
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

      {/* Charts section */}
      <div className="dashboard-section-header">
        <h2 className="dashboard-section-title">Activity Overview</h2>
      </div>
      <div className="charts-grid">
        <div className="chart-card">
          <h3 className="chart-title">Connections Over Time</h3>
          {chartError ? (
            <div className="chart-no-data">{chartError}</div>
          ) : (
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
                {honeypotTypes.length > 0 ? (
                  honeypotTypes.map(htype => (
                    <Line
                      key={htype}
                      type="monotone"
                      dataKey={htype}
                      stroke={
                        HONEYPOT_COLORS[htype] ||
                        ATTACK_TYPE_PALETTE[honeypotTypes.indexOf(htype) % ATTACK_TYPE_PALETTE.length]
                      }
                      strokeWidth={2}
                      dot={false}
                      name={htype.toUpperCase()}
                    />
                  ))
                ) : (
                  <>
                    <Line type="monotone" dataKey="ssh" stroke="#667eea" strokeWidth={2} dot={false} name="SSH" />
                    <Line type="monotone" dataKey="http" stroke="#764ba2" strokeWidth={2} dot={false} name="HTTP" />
                    <Line type="monotone" dataKey="ftp" stroke="#f093fb" strokeWidth={2} dot={false} name="FTP" />
                  </>
                )}
              </LineChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="chart-card">
          <h3 className="chart-title">Attack Types</h3>
          {chartError ? (
            <div className="chart-no-data">{chartError}</div>
          ) : attackTypeData.length === 0 ? (
            <div className="chart-no-data">No attack data recorded yet</div>
          ) : (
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
          )}
        </div>
      </div>

      {/* Analytics section */}
      <div className="dashboard-section-header">
        <h2 className="dashboard-section-title">Security Analytics</h2>
        <p className="dashboard-section-subtitle">
          {role === 'admin' ? 'Top attacker sources and captured credentials' : 'Top attacker sources'}
        </p>
      </div>
      <div className="analytics-grid">
        <SourceIPTable
          apiBase={API_BASE}
          timeFrom={timeFrom}
          compact={!sourcesExpanded}
          onViewAll={() => setSourcesExpanded(true)}
        />
        {role === 'admin' && (
          <CredentialTable
            apiBase={API_BASE}
            timeFrom={timeFrom}
            compact={!credentialsExpanded}
            onViewAll={() => setCredentialsExpanded(true)}
          />
        )}
      </div>

      {/* Collapse buttons when expanded */}
      {(sourcesExpanded || (role === 'admin' && credentialsExpanded)) && (
        <div className="analytics-collapse-row">
          {sourcesExpanded && (
            <button
              className="analytics-collapse-btn"
              onClick={() => setSourcesExpanded(false)}
            >
              Collapse Source IPs
            </button>
          )}
          {role === 'admin' && credentialsExpanded && (
            <button
              className="analytics-collapse-btn"
              onClick={() => setCredentialsExpanded(false)}
            >
              Collapse Credentials
            </button>
          )}
        </div>
      )}
    </div>
  );
};

export default Dashboard;
