import React, { useState, useEffect, useCallback } from 'react';
import { apiFetch, isUnauthorizedError } from '../utils/api';
import { downloadCsv } from '../utils/csv';
import { getCollectionState } from '../utils/dataState';
import DataState from './ui/DataState';
// This table is built from the shared card, button, and table classes, so it
// loads their styles itself instead of relying on another view having done so.
import './ui/Button.css';
import './ui/Card.css';
import './ui/DataTable.css';

const PAGE_SIZE = 10;

const SortIcon = ({ col, sortCol, sortDir }) => {
  if (sortCol !== col) {
    return <span className="sort-indicator" aria-hidden="true"> ↕</span>;
  }
  return (
    <span className="sort-indicator sort-indicator-active" aria-hidden="true">
      {sortDir === 'asc' ? ' ↑' : ' ↓'}
    </span>
  );
};

const SourceIPTable = ({ timeFrom, compact = false, onViewAll }) => {
  const [sources, setSources] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('');
  const [sortCol, setSortCol] = useState('event_count');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);

  const limit = compact ? 5 : 100;

  const fetchSources = useCallback(async () => {
    // The overview supplies the bound once its activity window is known.
    if (!timeFrom) return;
    try {
      setLoading(true);
      setError(null);
      // Encode the bound: an ISO 8601 offset contains "+", which a query string reads as a space.
      const result = await apiFetch(`/analytics/sources?limit=${limit}&time_from=${encodeURIComponent(timeFrom)}`);
      const data = (result.data && result.data.sources) || result.data || [];
      setSources(Array.isArray(data) ? data : []);
    } catch (err) {
      if (!isUnauthorizedError(err)) console.error('Error fetching source IPs:', err);
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [timeFrom, limit]);

  useEffect(() => {
    fetchSources();
  }, [fetchSources]);

  // Reset page when filter/sort changes
  useEffect(() => {
    setPage(0);
  }, [filter, sortCol, sortDir]);

  const handleSort = (col) => {
    if (compact) return;
    if (sortCol === col) {
      setSortDir(d => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(col);
      setSortDir('asc');
    }
  };

  // Column headers sort on click and, outside the compact view, on Enter or
  // Space, so the control is reachable without a pointer.
  const sortProps = (col) => ({
    onClick: () => handleSort(col),
    ...(compact ? {} : {
      tabIndex: 0,
      onKeyDown: (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          handleSort(col);
        }
      },
    }),
  });

  const getAriaSort = (col) => {
    if (sortCol !== col) return 'none';
    return sortDir === 'asc' ? 'ascending' : 'descending';
  };

  const filtered = sources.filter((s) => {
    if (!filter) return true;
    const ip = (s.ip || s.source_ip || '').toLowerCase();
    return ip.includes(filter.toLowerCase());
  });

  const sorted = [...filtered].sort((a, b) => {
    let aVal, bVal;
    switch (sortCol) {
      case 'ip':
        aVal = a.ip || a.source_ip || '';
        bVal = b.ip || b.source_ip || '';
        break;
      case 'protocols':
        aVal = (a.protocols || []).join(',');
        bVal = (b.protocols || []).join(',');
        break;
      case 'last_seen':
        aVal = a.last_seen ? new Date(a.last_seen).getTime() : 0;
        bVal = b.last_seen ? new Date(b.last_seen).getTime() : 0;
        break;
      default: // event_count
        aVal = a.event_count || a.count || 0;
        bVal = b.event_count || b.count || 0;
    }
    if (aVal < bVal) return sortDir === 'asc' ? -1 : 1;
    if (aVal > bVal) return sortDir === 'asc' ? 1 : -1;
    return 0;
  });

  const displayRows = compact
    ? sorted.slice(0, 5)
    : sorted.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  const totalPages = Math.ceil(sorted.length / PAGE_SIZE);

  const exportCSV = () => {
    downloadCsv(
      'source-ips.csv',
      ['IP Address', 'Events', 'Protocols', 'Last Seen'],
      sorted.map((s) => [
        s.ip || s.source_ip || '',
        s.event_count || s.count || 0,
        (s.protocols || []).join(';'),
        s.last_seen || '',
      ]),
    );
  };

  const dataState = getCollectionState({ loading, error, hasData: sources.length > 0 });
  if (!['ready', 'partial'].includes(dataState.kind)) {
    return (
      <div className="analytics-card ui-card">
        <h3 className="analytics-card-title ui-card__title">Top Source IPs</h3>
        <DataState
          state={dataState}
          onRetry={fetchSources}
          emptyTitle="No source activity"
          emptyDescription="No source addresses were recorded in the selected time range."
        />
      </div>
    );
  }

  return (
    <div className="analytics-card ui-card">
      <div className="analytics-card-header ui-card__header">
        <h3 className="analytics-card-title ui-card__title">Top Source IPs</h3>
        {compact && onViewAll && (
          <button className="analytics-view-all-btn btn btn--secondary btn--sm" onClick={onViewAll}>
            View All
          </button>
        )}
        {!compact && (
          <div className="analytics-controls">
            <input
              className="analytics-filter-input"
              type="text"
              placeholder="Filter by IP..."
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              aria-label="Filter by IP address"
            />
            <button
              className="analytics-export-btn btn btn--secondary btn--sm"
              onClick={exportCSV}
              aria-label="Export source IPs as CSV"
            >
              Export CSV
            </button>
          </div>
        )}
      </div>

      {sources.length === 0 ? (
        <div className="analytics-empty">No source IP data available</div>
      ) : (
        <>
          <div className="analytics-table-wrapper data-table-wrap" role="region" aria-label="Source IP table" tabIndex="0">
            <table className={`analytics-table data-table${compact ? ' data-table--compact' : ''}`}>
              <thead>
                <tr>
                  <th
                    aria-sort={getAriaSort('ip')}
                    {...sortProps('ip')}
                    className={compact ? '' : 'sortable'}
                  >
                    IP Address
                    {!compact && <SortIcon col="ip" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('event_count')}
                    {...sortProps('event_count')}
                    className={compact ? '' : 'sortable'}
                  >
                    Events
                    {!compact && <SortIcon col="event_count" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('protocols')}
                    {...sortProps('protocols')}
                    className={compact ? '' : 'sortable'}
                  >
                    Protocols
                    {!compact && <SortIcon col="protocols" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('last_seen')}
                    {...sortProps('last_seen')}
                    className={compact ? '' : 'sortable'}
                  >
                    Last Seen
                    {!compact && <SortIcon col="last_seen" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                </tr>
              </thead>
              <tbody>
                {displayRows.map((source, index) => {
                  const eventCount = source.event_count || source.count || 0;
                  const isBruteForce = eventCount > 20;
                  return (
                    <tr
                      key={source.ip || index}
                      className={isBruteForce ? 'row-warning' : ''}
                    >
                      <td className="ip-cell">{source.ip || source.source_ip || '-'}</td>
                      <td className={isBruteForce ? 'count-warning' : ''}>{eventCount}</td>
                      <td>{source.protocols ? source.protocols.join(', ') : '-'}</td>
                      <td className="time-cell">
                        {source.last_seen
                          ? new Date(source.last_seen).toLocaleString()
                          : '-'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
      </div>

      {dataState.kind === 'partial' && (
        <DataState state={dataState} onRetry={fetchSources} compact />
      )}

      {!compact && (
            <div className="analytics-pagination">
              <span className="analytics-total">{sorted.length} result{sorted.length !== 1 ? 's' : ''}</span>
              <div className="pagination-controls">
                <button
                  className="pagination-btn"
                  onClick={() => setPage((p) => p - 1)}
                  disabled={page === 0}
                  aria-label="Previous page"
                >
                  Prev
                </button>
                <span className="pagination-info">
                  {page + 1} / {totalPages || 1}
                </span>
                <button
                  className="pagination-btn"
                  onClick={() => setPage((p) => p + 1)}
                  disabled={page >= totalPages - 1}
                  aria-label="Next page"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
};

export default SourceIPTable;
