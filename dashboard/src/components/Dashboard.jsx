import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer
} from 'recharts';
import SourceIPTable from './SourceIPTable';
import CredentialTable from './CredentialTable';
import DataState from './ui/DataState';
import useDashboardSummary from '../hooks/useDashboardSummary';
import { apiFetch, isUnauthorizedError } from '../utils/api';
import { getCollectionState } from '../utils/dataState';
import {
  TIME_RANGE_CONFIG,
  TIME_RANGE_LABELS,
  buildEmptyTimeSeries,
  getChartDomainDescription,
  getTimeFromIso,
  processTimeSeriesData,
} from '../utils/timeSeries';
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

const Dashboard = ({ role }) => {
  const [reduceMotion, setReduceMotion] = useState(
    () => window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  );
  const [connectionData, setConnectionData] = useState([]);
  const [attackTypeData, setAttackTypeData] = useState([]);
  const [honeypotTypes, setHoneypotTypes] = useState([]);
  const [chartLoading, setChartLoading] = useState(true);
  const [chartError, setChartError] = useState(null);
  const chartRangeRef = useRef(null);
  const [timeRange, setTimeRange] = useState('24h');

  // Analytics table expansion state
  const [sourcesExpanded, setSourcesExpanded] = useState(false);
  const [credentialsExpanded, setCredentialsExpanded] = useState(false);

  const {
    summary,
    loading: summaryLoading,
    refreshing: summaryRefreshing,
    error: summaryError,
    refetch: refreshSummary,
  } = useDashboardSummary(30000);

  const timeFrom = getTimeFromIso(timeRange);
  const chartDomain = getChartDomainDescription(timeRange, connectionData);
  const chartState = getCollectionState({
    loading: chartLoading,
    error: chartError,
    hasData: chartRangeRef.current === timeRange,
  });
  const canRenderCharts = ['ready', 'partial'].includes(chartState.kind);

  const fetchAlerts = useCallback(async () => {
    setChartLoading(true);
    try {
      const referenceTime = Date.now();
      const currentTimeFrom = getTimeFromIso(timeRange, referenceTime);
      const result = await apiFetch(`/alerts?limit=200&time_from=${currentTimeFrom}`);
      const alerts = (result.data && result.data.alerts) || [];
      const aggregation = processTimeSeriesData(alerts, timeRange, referenceTime);

      setConnectionData(aggregation.data);
      setAttackTypeData(processAttackTypeData(aggregation.alerts));
      setHoneypotTypes(aggregation.honeypotTypes);
      chartRangeRef.current = timeRange;
      setChartError(null);
    } catch (err) {
      if (!isUnauthorizedError(err)) console.error('Error fetching alerts:', err);
      setChartError(err);
      if (chartRangeRef.current !== timeRange) {
        setConnectionData(buildEmptyTimeSeries(timeRange));
        setAttackTypeData([]);
        setHoneypotTypes([]);
      }
    } finally {
      setChartLoading(false);
    }
  }, [timeRange]);

  useEffect(() => {
    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    const handleChange = (event) => setReduceMotion(event.matches);
    mediaQuery.addEventListener('change', handleChange);
    return () => mediaQuery.removeEventListener('change', handleChange);
  }, []);

  useEffect(() => {
    fetchAlerts();
    const alertsInterval = setInterval(fetchAlerts, 30000);
    return () => clearInterval(alertsInterval);
  }, [fetchAlerts]);

  const lastUpdated = summary
    ? new Date(summary.generated_at).toLocaleTimeString()
    : null;
  const summaryState = summaryError ? (summary ? 'stale' : 'unavailable') : (summary ? 'current' : 'loading');
  let refreshMessage = 'Loading summary...';
  if (summaryError && summary) {
    refreshMessage = `Refresh failed, showing data from ${lastUpdated}`;
  } else if (summaryError) {
    refreshMessage = 'Refresh failed, summary unavailable';
  } else if (summaryRefreshing && summary) {
    refreshMessage = `Refreshing, last updated ${lastUpdated}`;
  } else if (summary) {
    refreshMessage = `Last updated: ${lastUpdated}`;
  }

  const summaryValue = (field) => {
    if (summary) return summary[field];
    return summaryLoading ? '...' : 'Unavailable';
  };
  const summaryValueState = summary ? 'available' : (summaryLoading ? 'loading' : 'unavailable');

  return (
    <div className="dashboard">
      {/* Header */}
      <header className="dashboard-header">
        <h1>Dashboard Overview</h1>
        <div className="dashboard-refresh">
          <div
            className={`last-updated ${summaryState}`}
            data-testid="summary-refresh-state"
            data-state={summaryState}
            aria-live="polite"
            title={summaryError?.message || undefined}
          >
            {refreshMessage}
          </div>
          <button type="button" onClick={refreshSummary} disabled={summaryRefreshing}>
            {summaryRefreshing ? 'Refreshing...' : 'Refresh summary'}
          </button>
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
              aria-label={`${TIME_RANGE_CONFIG[label].rangeLabel}, ${TIME_RANGE_CONFIG[label].intervalLabel}`}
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
          <div className="stat-value" data-testid="total-assets" data-state={summaryValueState}>
            {summaryValue('total_assets')}
          </div>
        </div>
        <div className="stat-card">
          <h3>Running Assets</h3>
          <div className="stat-value running" data-testid="running-assets" data-state={summaryValueState}>
            {summaryValue('running_assets')}
          </div>
        </div>
        <div className="stat-card">
          <h3>Total Connections</h3>
          <div className="stat-value" data-testid="total-connections" data-state={summaryValueState}>
            {summaryValue('total_connections')}
          </div>
        </div>
        <div className="stat-card">
          <h3>Recent Alerts ({summary?.recent_alert_window.hours || 24}h)</h3>
          <div className="stat-value alerts" data-testid="recent-alerts" data-state={summaryValueState}>
            {summaryValue('recent_alerts')}
          </div>
        </div>
      </div>

      {/* Charts section */}
      <div className="dashboard-section-header">
        <h2 className="dashboard-section-title">Activity Overview</h2>
      </div>
      <div className="charts-grid">
        <div className="chart-card">
          <h3 className="chart-title">Connections Over Time</h3>
          <p className="chart-domain" data-testid="chart-domain" aria-live="polite">
            {chartDomain}
          </p>
          {!canRenderCharts ? (
            <DataState state={chartState} onRetry={fetchAlerts} />
          ) : (
            <>
            {chartState.kind === 'partial' && (
              <DataState state={chartState} onRetry={fetchAlerts} compact />
            )}
            <ResponsiveContainer width="100%" height={300}>
              <LineChart data={connectionData}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
                <XAxis
                  dataKey="time"
                  tick={{ fill: 'var(--text-secondary)', fontSize: 12 }}
                  interval="preserveStartEnd"
                  minTickGap={24}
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
                      isAnimationActive={!reduceMotion}
                      name={htype.toUpperCase()}
                    />
                  ))
                ) : (
                  <>
                    <Line type="monotone" dataKey="ssh" stroke="#667eea" strokeWidth={2} dot={false} isAnimationActive={!reduceMotion} name="SSH" />
                    <Line type="monotone" dataKey="http" stroke="#764ba2" strokeWidth={2} dot={false} isAnimationActive={!reduceMotion} name="HTTP" />
                    <Line type="monotone" dataKey="ftp" stroke="#f093fb" strokeWidth={2} dot={false} isAnimationActive={!reduceMotion} name="FTP" />
                  </>
                )}
              </LineChart>
            </ResponsiveContainer>
            </>
          )}
        </div>

        <div className="chart-card">
          <h3 className="chart-title">Attack Types</h3>
          {!canRenderCharts ? (
            <DataState state={chartState} onRetry={fetchAlerts} />
          ) : (
            <>
            {chartState.kind === 'partial' && (
              <DataState state={chartState} onRetry={fetchAlerts} compact />
            )}
            {attackTypeData.length === 0 ? (
              <DataState
                state={{ kind: 'empty', stale: false }}
                emptyTitle="No attack activity"
                emptyDescription="No events were recorded in the selected time range."
              />
            ) : (
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={attackTypeData}
                  cx="50%"
                  cy="50%"
                  outerRadius={100}
                  dataKey="value"
                  isAnimationActive={!reduceMotion}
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
            </>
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
          timeFrom={timeFrom}
          compact={!sourcesExpanded}
          onViewAll={() => setSourcesExpanded(true)}
        />
        {role === 'admin' && (
          <CredentialTable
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
