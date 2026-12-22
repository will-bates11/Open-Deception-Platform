import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Clock3,
  Minus,
  Radio,
  RefreshCw,
  ServerCog,
  ShieldAlert,
  UsersRound,
} from 'lucide-react';
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

import useDashboardActivity from '../hooks/useDashboardActivity';
import useDashboardSummary from '../hooks/useDashboardSummary';
import { getCollectionState } from '../utils/dataState';
import { formatDateTime } from '../utils/formatters';
import { useRefreshSeconds } from '../utils/refreshPreference';
import { TIME_RANGE_CONFIG, TIME_RANGE_LABELS, getTimeFromIso } from '../utils/timeSeries';
import CredentialTable from './CredentialTable';
import SourceIPTable from './SourceIPTable';
import Banner from './ui/Banner';
import Badge from './ui/Badge';
import DataState from './ui/DataState';
import StatusIndicator from './ui/StatusIndicator';
import './Dashboard.css';

const CHART_COLORS = ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)', 'var(--chart-4)', 'var(--chart-5)', 'var(--chart-6)'];
const numberFormatter = new Intl.NumberFormat();

const formatNumber = (value) => (Number.isInteger(value) ? numberFormatter.format(value) : 'Unavailable');
const formatLabel = (value) => String(value || 'unknown').replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
const formatTime = (value) => formatDateTime(value, 'Time unavailable', {
  month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit',
});

const trendDetails = (current, previous) => {
  const change = current - previous;
  if (change === 0) return { label: 'No change from previous period', tone: 'neutral', Icon: Minus };
  if (previous === 0) return { label: `${formatNumber(current)} new in this period`, tone: change > 0 ? 'up' : 'down', Icon: change > 0 ? ArrowUpRight : ArrowDownRight };
  const percent = Math.round((Math.abs(change) / previous) * 100);
  return {
    label: `${percent}% ${change > 0 ? 'higher' : 'lower'} than previous period`,
    tone: change > 0 ? 'up' : 'down',
    Icon: change > 0 ? ArrowUpRight : ArrowDownRight,
  };
};

function MetricCard({ icon: Icon, label, value, context, to, trend, tone = 'default', testId }) {
  const TrendIcon = trend?.Icon;
  return (
    <Link className={`overview-metric overview-metric--${tone}`} to={to}>
      <span className="overview-metric__icon" aria-hidden="true"><Icon /></span>
      <span className="overview-metric__copy">
        <span className="overview-metric__label">{label}</span>
        <strong data-testid={testId}>{value}</strong>
        <span className="overview-metric__context">{context}</span>
        {trend && <span className={`overview-metric__trend overview-metric__trend--${trend.tone}`}><TrendIcon aria-hidden="true" />{trend.label}</span>}
      </span>
    </Link>
  );
}

function DistributionList({ title, description, values, total, variant = 'protocol' }) {
  const visible = values.slice(0, 6);
  return (
    <section className="dashboard-panel distribution-panel" aria-labelledby={`${variant}-distribution-title`}>
      <header className="dashboard-panel__header">
        <div><h2 id={`${variant}-distribution-title`}>{title}</h2><p>{description}</p></div>
      </header>
      {visible.length === 0 ? (
        <p className="dashboard-panel__empty">No activity in this range.</p>
      ) : (
        <ol className="distribution-list">
          {visible.map((item, index) => {
            const percent = total > 0 ? Math.round((item.count / total) * 100) : 0;
            return (
              <li key={item.name}>
                <div><span><span className={`distribution-marker distribution-marker--${variant}-${index + 1}`} aria-hidden="true" />{formatLabel(item.name)}</span><strong>{formatNumber(item.count)} <small>({percent}%)</small></strong></div>
                <span className="distribution-track" aria-hidden="true"><span style={{ width: `${percent}%` }} /></span>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

function SeverityPanel({ counts, total }) {
  const values = ['high', 'medium', 'low', 'unknown'].map((name) => ({ name, count: counts?.[name] || 0 }));
  return (
    <section className="dashboard-panel severity-panel" aria-labelledby="severity-title">
      <header className="dashboard-panel__header"><div><h2 id="severity-title">Severity profile</h2><p>Risk classification for the selected range.</p></div></header>
      <ul className="severity-list">
        {values.map(({ name, count }) => (
          <li key={name}>
            <span className={`severity-symbol severity-symbol--${name}`} aria-hidden="true">{name === 'high' ? '!' : name === 'medium' ? '▲' : name === 'low' ? '●' : '?'}</span>
            <span><strong>{formatLabel(name)}</strong><small>{total ? `${Math.round((count / total) * 100)}% of activity` : 'No activity'}</small></span>
            <b>{formatNumber(count)}</b>
          </li>
        ))}
      </ul>
    </section>
  );
}

function RecentHighActivity({ events }) {
  return (
    <section className="dashboard-panel critical-panel" aria-labelledby="critical-activity-title">
      <header className="dashboard-panel__header">
        <div><h2 id="critical-activity-title">High-priority activity</h2><p>Newest high-severity events requiring review.</p></div>
        <Link to="/alerts">Open event stream <ArrowRight aria-hidden="true" /></Link>
      </header>
      {events.length === 0 ? (
        <div className="critical-panel__clear"><CheckCircle2 aria-hidden="true" /><span><strong>No high-severity events</strong><small>The selected range has no high-priority activity.</small></span></div>
      ) : (
        <ol className="critical-list">
          {events.map((event, index) => (
            <li key={event.id || `${event.timestamp}-${index}`}>
              <Link to={event.id ? `/alerts?event=${event.id}` : '/alerts'}>
                <span className="critical-list__marker" aria-hidden="true"><ShieldAlert /></span>
                <span className="critical-list__content"><strong>{formatLabel(event.event_type)}</strong><small>{event.source_ip || 'Unknown source'} · {(event.protocol || event.honeypot_type || 'unknown').toUpperCase()}</small></span>
                <time dateTime={event.timestamp}>{formatTime(event.timestamp)}</time>
                <ArrowRight aria-hidden="true" />
              </Link>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function ActivityChart({ activity, reduceMotion }) {
  const protocols = activity.protocol_counts.map((item) => item.name);
  const range = TIME_RANGE_CONFIG[activity.range];
  const chartData = activity.buckets.map((bucket) => ({
    time: new Intl.DateTimeFormat(undefined, range.labelOptions).format(new Date(bucket.start)),
    start: bucket.start,
    total: bucket.total,
    ...Object.fromEntries(protocols.map((protocol) => [protocol, 0])),
    ...bucket.protocols,
  }));
  const summary = `${formatNumber(activity.total_events)} events across ${formatNumber(activity.unique_sources)} unique sources, ${range.rangeLabel.toLowerCase()}.`;

  return (
    <figure className="dashboard-panel activity-chart" aria-labelledby="activity-chart-title" aria-describedby="activity-chart-summary">
      <header className="dashboard-panel__header"><div><h2 id="activity-chart-title">Activity trend</h2><p id="activity-chart-summary">{summary} Aggregated in {range.intervalLabel}.</p></div><Badge variant="info">{range.rangeLabel}</Badge></header>
      <div className="activity-chart__canvas" aria-hidden="true">
        <ResponsiveContainer width="100%" height={300}>
          <LineChart data={chartData} accessibilityLayer={false}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
            <XAxis dataKey="time" tick={{ fill: 'var(--color-text-muted)', fontSize: 11 }} interval="preserveStartEnd" minTickGap={28} />
            <YAxis allowDecimals={false} tick={{ fill: 'var(--color-text-muted)', fontSize: 11 }} width={36} />
            <Tooltip contentStyle={{ background: 'var(--color-surface-raised)', border: '1px solid var(--color-border)', borderRadius: '10px', color: 'var(--color-text)' }} />
            <Legend />
            {protocols.map((protocol, index) => (
              <Line key={protocol} type="monotone" dataKey={protocol} name={protocol.toUpperCase()} stroke={CHART_COLORS[index % CHART_COLORS.length]} strokeWidth={2.25} dot={false} isAnimationActive={!reduceMotion} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      </div>
      <details className="dashboard-data-table">
        <summary>View activity data table</summary>
        <div role="region" aria-label="Activity trend data" tabIndex="0">
          <table>
            <caption>{summary}</caption>
            <thead><tr><th scope="col">Interval</th>{protocols.map((protocol) => <th scope="col" key={protocol}>{protocol.toUpperCase()}</th>)}<th scope="col">Total</th></tr></thead>
            <tbody>{chartData.map((bucket) => <tr key={bucket.start}><th scope="row">{bucket.time}</th>{protocols.map((protocol) => <td key={protocol}>{bucket[protocol] || 0}</td>)}<td>{bucket.total}</td></tr>)}</tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

export default function Dashboard({ role }) {
  const [timeRange, setTimeRange] = useState('24h');
  const [sourcesExpanded, setSourcesExpanded] = useState(false);
  const [credentialsExpanded, setCredentialsExpanded] = useState(false);
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const refreshSeconds = useRefreshSeconds();
  const summaryRequest = useDashboardSummary(refreshSeconds * 1000);
  const activityRequest = useDashboardActivity(timeRange, refreshSeconds * 1000);
  const activity = activityRequest.activity?.range === timeRange ? activityRequest.activity : null;
  const activityState = getCollectionState({ loading: activityRequest.loading, error: activityRequest.error, hasData: Boolean(activity) });
  const summary = summaryRequest.summary;
  const isRefreshing = summaryRequest.refreshing || activityRequest.refreshing;

  const eventTrend = useMemo(() => activity ? trendDetails(activity.total_events, activity.previous_total_events) : null, [activity]);
  const highTrend = useMemo(() => activity ? trendDetails(activity.severity_counts.high, activity.previous_high_severity) : null, [activity]);
  const selectedRange = TIME_RANGE_CONFIG[timeRange];
  const lastUpdated = [summary?.generated_at, activity?.generated_at]
    .filter(Boolean)
    .sort()
    .at(0);
  // Computed once per selected range. A value derived from the current time on
  // every render would change each time and make the tables refetch each time.
  const fallbackTimeFrom = useMemo(() => getTimeFromIso(timeRange), [timeRange]);
  // The tables share the lower bound of the activity response so the whole
  // overview describes one window. Until it arrives they wait instead of
  // requesting a provisional window that is replaced a moment later.
  const timeFrom = activity?.from || (activityRequest.error ? fallbackTimeFrom : null);

  const refreshAll = () => {
    summaryRequest.refetch();
    activityRequest.refetch();
  };

  const coverageTone = summary?.unhealthy_assets > 0 ? 'danger' : summary?.running_assets === summary?.total_assets && summary?.total_assets > 0 ? 'success' : 'warning';

  return (
    <div className="dashboard">
      <section className="dashboard-command-bar" aria-label="Dashboard controls">
        <div className="dashboard-range">
          <span><Clock3 aria-hidden="true" />Activity range</span>
          <div role="group" aria-label="Activity time range">
            {TIME_RANGE_LABELS.map((rangeKey) => (
              <button key={rangeKey} type="button" aria-pressed={timeRange === rangeKey} onClick={() => setTimeRange(rangeKey)}>{rangeKey}</button>
            ))}
          </div>
        </div>
        <div className="dashboard-command-bar__actions">
          <button className="dashboard-refresh" type="button" onClick={refreshAll} disabled={isRefreshing}><RefreshCw aria-hidden="true" />{isRefreshing ? 'Refreshing' : 'Refresh'}</button>
        </div>
      </section>

      <div className="dashboard-status-row" aria-live="polite">
        <StatusIndicator status={activityRequest.error || summaryRequest.error ? 'warning' : 'online'} label={activityRequest.error || summaryRequest.error ? 'Refresh degraded' : `Polling every ${refreshSeconds} seconds`} />
        <span>{lastUpdated ? `Data generated ${formatTime(lastUpdated)}` : 'Waiting for platform data'}</span>
        <span>{selectedRange.rangeLabel}, {selectedRange.intervalLabel}</span>
      </div>

      {summaryRequest.error && summary && <Banner variant="warning" title="Coverage data may be stale">The last summary refresh failed. Previously verified coverage values remain visible.</Banner>}
      {summary && summary.unhealthy_assets > 0 && (
        <Banner variant="danger" title={`${summary.unhealthy_assets} deception ${summary.unhealthy_assets === 1 ? 'asset requires' : 'assets require'} attention`}>
          Unhealthy assets: {summary.unhealthy_asset_ids.join(', ')}. <Link to="/assets">Review asset health</Link>
        </Banner>
      )}

      <section className="overview-metrics" aria-label="Operational overview">
        <MetricCard icon={ServerCog} label="Active deception assets" value={summary ? `${summary.running_assets}/${summary.total_assets}` : 'Unavailable'} context={summary ? `${summary.unhealthy_assets} unhealthy, ${summary.stopped_assets} stopped` : 'Coverage summary unavailable'} to="/assets" tone={coverageTone} testId="running-assets" />
        <MetricCard icon={Activity} label={`Events, ${selectedRange.rangeLabel.toLowerCase()}`} value={formatNumber(activity?.total_events)} context="All captured activity in the exact selected range" to="/alerts" trend={eventTrend} testId="range-events" />
        <MetricCard icon={ShieldAlert} label="High-severity activity" value={formatNumber(activity?.severity_counts?.high)} context="Events classified for immediate review" to="/alerts?severity=high" trend={highTrend} tone={activity?.severity_counts?.high > 0 ? 'danger' : 'success'} testId="high-severity-events" />
        <MetricCard icon={UsersRound} label="Unique attacker sources" value={formatNumber(activity?.unique_sources)} context="Distinct source addresses observed" to="/alerts" testId="unique-sources" />
      </section>

      {!summary && !summaryRequest.loading && <DataState state={getCollectionState({ loading: false, error: summaryRequest.error, hasData: false })} onRetry={summaryRequest.refetch} />}
      {!['ready', 'partial'].includes(activityState.kind) ? (
        <DataState state={activityState} onRetry={activityRequest.refetch} emptyTitle="No activity in this range" emptyDescription="The platform is online and no events were recorded in the selected period." />
      ) : (
        <>
          {activityState.kind === 'partial' && <DataState state={activityState} onRetry={activityRequest.refetch} compact />}
          {!activity.complete_history && <Banner variant="warning" title="Limited activity history">Persistent event storage is unavailable. Aggregations cover only the in-memory event window.</Banner>}
          {activity.total_events === 0 ? (
            <section className="dashboard-panel dashboard-zero-state"><CheckCircle2 aria-hidden="true" /><div><h2>No adversary activity in this range</h2><p>Coverage remains active. Expand the time range or review deployed asset health.</p></div><Link to="/assets">Review coverage <ArrowRight aria-hidden="true" /></Link></section>
          ) : (
            <>
              <section className="dashboard-priority-grid" aria-label="Priority situational awareness">
                <ActivityChart activity={activity} reduceMotion={reduceMotion} />
                <RecentHighActivity events={activity.recent_high} />
              </section>
              <section className="dashboard-distribution-grid" aria-label="Activity composition">
                <SeverityPanel counts={activity.severity_counts} total={activity.total_events} />
                <DistributionList title="Protocol activity" description="Where captured activity is landing." values={activity.protocol_counts} total={activity.total_events} variant="protocol" />
                <DistributionList title="Event techniques" description="Most frequent observed event types." values={activity.event_type_counts} total={activity.total_events} variant="event" />
              </section>
            </>
          )}
        </>
      )}

      <section className="dashboard-section-heading">
        <div><span>Investigation context</span><h2>Attacker intelligence</h2><p>Top sources{role === 'admin' ? ' and captured credentials' : ''} for {selectedRange.rangeLabel.toLowerCase()}.</p></div>
        <Badge variant={role === 'admin' ? 'info' : 'neutral'}>{role === 'admin' ? 'Administrator view' : 'Viewer view'}</Badge>
      </section>
      <section className="analytics-grid">
        <SourceIPTable timeFrom={timeFrom} compact={!sourcesExpanded} onViewAll={() => setSourcesExpanded(true)} />
        {role === 'admin' && <CredentialTable timeFrom={timeFrom} compact={!credentialsExpanded} onViewAll={() => setCredentialsExpanded(true)} />}
      </section>
      {(sourcesExpanded || (role === 'admin' && credentialsExpanded)) && (
        <div className="analytics-collapse-row">
          {sourcesExpanded && <button type="button" onClick={() => setSourcesExpanded(false)}>Collapse source details</button>}
          {role === 'admin' && credentialsExpanded && <button type="button" onClick={() => setCredentialsExpanded(false)}>Collapse credential details</button>}
        </div>
      )}
      <p className="dashboard-history-note"><Radio aria-hidden="true" />Geographic attribution is not shown because the platform does not currently collect verified location data.</p>
    </div>
  );
}
