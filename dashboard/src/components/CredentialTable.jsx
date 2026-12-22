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

const CredentialTable = ({ timeFrom, compact = false, onViewAll }) => {
  const [credentials, setCredentials] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('');
  const [sortCol, setSortCol] = useState('count');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);

  const limit = compact ? 5 : 100;

  const fetchCredentials = useCallback(async () => {
    // The overview supplies the bound once its activity window is known.
    if (!timeFrom) return;
    try {
      setLoading(true);
      setError(null);
      // Encode the bound: an ISO 8601 offset contains "+", which a query string reads as a space.
      const result = await apiFetch(`/analytics/credentials?limit=${limit}&time_from=${encodeURIComponent(timeFrom)}`);
      const data = (result.data && result.data.credentials) || result.data || [];
      setCredentials(Array.isArray(data) ? data : []);
    } catch (err) {
      if (!isUnauthorizedError(err)) console.error('Error fetching credentials:', err);
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [timeFrom, limit]);

  useEffect(() => {
    fetchCredentials();
  }, [fetchCredentials]);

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

  const filtered = credentials.filter((c) => {
    if (!filter) return true;
    const username = (c.username || '').toLowerCase();
    const password = (c.password || '').toLowerCase();
    const term = filter.toLowerCase();
    return username.includes(term) || password.includes(term);
  });

  const sorted = [...filtered].sort((a, b) => {
    let aVal, bVal;
    switch (sortCol) {
      case 'username':
        aVal = a.username || '';
        bVal = b.username || '';
        break;
      case 'password':
        aVal = a.password || '';
        bVal = b.password || '';
        break;
      case 'protocols':
        aVal = (a.protocols || []).join(',');
        bVal = (b.protocols || []).join(',');
        break;
      default: // count
        aVal = a.count || 0;
        bVal = b.count || 0;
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
      'credentials.csv',
      ['Username', 'Password', 'Count', 'Protocols'],
      sorted.map((c) => [c.username || '', c.password || '', c.count || 0, (c.protocols || []).join(';')]),
    );
  };

  const dataState = getCollectionState({ loading, error, hasData: credentials.length > 0 });
  if (!['ready', 'partial'].includes(dataState.kind)) {
    return (
      <div className="analytics-card ui-card">
        <h3 className="analytics-card-title ui-card__title">Top Credentials</h3>
        <DataState
          state={dataState}
          onRetry={fetchCredentials}
          emptyTitle="No captured credentials"
          emptyDescription="No credential attempts were recorded in the selected time range."
        />
      </div>
    );
  }

  return (
    <div className="analytics-card ui-card">
      <div className="analytics-card-header ui-card__header">
        <h3 className="analytics-card-title ui-card__title">Top Credentials</h3>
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
              placeholder="Filter by username or password..."
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              aria-label="Filter by username or password"
            />
            <button
              className="analytics-export-btn btn btn--secondary btn--sm"
              onClick={exportCSV}
              aria-label="Export credentials as CSV"
            >
              Export CSV
            </button>
          </div>
        )}
      </div>

      {credentials.length === 0 ? (
        <div className="analytics-empty">No credential data available</div>
      ) : (
        <>
          <div className="analytics-table-wrapper data-table-wrap" role="region" aria-label="Captured credentials table" tabIndex="0">
            <table className={`analytics-table data-table${compact ? ' data-table--compact' : ''}`}>
              <thead>
                <tr>
                  <th
                    aria-sort={getAriaSort('username')}
                    {...sortProps('username')}
                    className={compact ? '' : 'sortable'}
                  >
                    Username
                    {!compact && <SortIcon col="username" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('password')}
                    {...sortProps('password')}
                    className={compact ? '' : 'sortable'}
                  >
                    Password
                    {!compact && <SortIcon col="password" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('count')}
                    {...sortProps('count')}
                    className={compact ? '' : 'sortable'}
                  >
                    Count
                    {!compact && <SortIcon col="count" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('protocols')}
                    {...sortProps('protocols')}
                    className={compact ? '' : 'sortable'}
                  >
                    Protocols
                    {!compact && <SortIcon col="protocols" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                </tr>
              </thead>
              <tbody>
                {displayRows.map((cred, index) => (
                  <tr key={index}>
                    <td className="credential-cell">{cred.username || '-'}</td>
                    <td className="credential-cell">{cred.password || '-'}</td>
                    <td>{cred.count || 0}</td>
                    <td className="data-table__wrap">{cred.protocols ? cred.protocols.join(', ') : '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
      </div>

      {dataState.kind === 'partial' && (
        <DataState state={dataState} onRetry={fetchCredentials} compact />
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

export default CredentialTable;
