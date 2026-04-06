import React, { useState, useEffect, useCallback } from 'react';

const getAuthHeaders = () => {
  const token = localStorage.getItem('auth_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
};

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

const CredentialTable = ({ apiBase, timeFrom, compact = false, onViewAll }) => {
  const [credentials, setCredentials] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('');
  const [sortCol, setSortCol] = useState('count');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(0);

  const limit = compact ? 5 : 100;

  const fetchCredentials = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const url = `${apiBase}/analytics/credentials?limit=${limit}&time_from=${timeFrom}`;
      const response = await fetch(url, { headers: getAuthHeaders() });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const result = await response.json();
      const data = (result.data && result.data.credentials) || result.data || [];
      setCredentials(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error('Error fetching credentials:', err);
      setError('Failed to load credential data');
    } finally {
      setLoading(false);
    }
  }, [apiBase, timeFrom, limit]);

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
    const header = ['Username', 'Password', 'Count', 'Protocols'];
    const rows = sorted.map((c) => [
      `"${(c.username || '').replace(/"/g, '""')}"`,
      `"${(c.password || '').replace(/"/g, '""')}"`,
      c.count || 0,
      (c.protocols || []).join(';'),
    ]);
    const csv = [header, ...rows].map((r) => r.join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'credentials.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return (
      <div className="analytics-card">
        <h3 className="analytics-card-title">Top Credentials</h3>
        <div className="analytics-loading">Loading...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="analytics-card">
        <h3 className="analytics-card-title">Top Credentials</h3>
        <div className="analytics-error">{error}</div>
      </div>
    );
  }

  return (
    <div className="analytics-card">
      <div className="analytics-card-header">
        <h3 className="analytics-card-title">Top Credentials</h3>
        {compact && onViewAll && (
          <button className="analytics-view-all-btn" onClick={onViewAll}>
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
              className="analytics-export-btn"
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
          <div className="analytics-table-wrapper">
            <table className="analytics-table">
              <thead>
                <tr>
                  <th
                    aria-sort={getAriaSort('username')}
                    onClick={() => handleSort('username')}
                    className={compact ? '' : 'sortable'}
                  >
                    Username
                    {!compact && <SortIcon col="username" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('password')}
                    onClick={() => handleSort('password')}
                    className={compact ? '' : 'sortable'}
                  >
                    Password
                    {!compact && <SortIcon col="password" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('count')}
                    onClick={() => handleSort('count')}
                    className={compact ? '' : 'sortable'}
                  >
                    Count
                    {!compact && <SortIcon col="count" sortCol={sortCol} sortDir={sortDir} />}
                  </th>
                  <th
                    aria-sort={getAriaSort('protocols')}
                    onClick={() => handleSort('protocols')}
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
                    <td>{cred.protocols ? cred.protocols.join(', ') : '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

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
