import React, { useState, useEffect, useCallback } from 'react';

// Auth header helper – reads JWT from localStorage
const getAuthHeaders = () => {
  const headers = {};
  const token = localStorage.getItem('auth_token');
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
};

const SourceIPTable = ({ apiBase, timeFrom }) => {
  const [sources, setSources] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchSources = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const url = `${apiBase}/analytics/sources?limit=10&time_from=${timeFrom}`;
      const response = await fetch(url, {
        headers: getAuthHeaders(),
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const result = await response.json();
      const data = (result.data && result.data.sources) || result.data || [];
      setSources(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error('Error fetching source IPs:', err);
      setError('Failed to load source IP data');
    } finally {
      setLoading(false);
    }
  }, [apiBase, timeFrom]);

  useEffect(() => {
    fetchSources();
  }, [fetchSources]);

  if (loading) {
    return (
      <div className="analytics-card">
        <h3 className="analytics-card-title">Top Source IPs</h3>
        <div className="analytics-loading">Loading...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="analytics-card">
        <h3 className="analytics-card-title">Top Source IPs</h3>
        <div className="analytics-error">{error}</div>
      </div>
    );
  }

  if (sources.length === 0) {
    return (
      <div className="analytics-card">
        <h3 className="analytics-card-title">Top Source IPs</h3>
        <div className="analytics-empty">No source IP data available</div>
      </div>
    );
  }

  return (
    <div className="analytics-card">
      <h3 className="analytics-card-title">Top Source IPs</h3>
      <div className="analytics-table-wrapper">
        <table className="analytics-table">
          <thead>
            <tr>
              <th>IP Address</th>
              <th>Events</th>
              <th>Protocols</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {sources.map((source, index) => {
              const eventCount = source.event_count || source.count || 0;
              const isBruteForce = eventCount > 20;
              return (
                <tr
                  key={source.ip || index}
                  className={isBruteForce ? 'row-warning' : ''}
                >
                  <td className="ip-cell">{source.ip || source.source_ip || '-'}</td>
                  <td className={isBruteForce ? 'count-warning' : ''}>
                    {eventCount}
                  </td>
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
    </div>
  );
};

export default SourceIPTable;
