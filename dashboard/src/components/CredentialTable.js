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

const CredentialTable = ({ apiBase, timeFrom }) => {
  const [credentials, setCredentials] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchCredentials = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const url = `${apiBase}/analytics/credentials?limit=10&time_from=${timeFrom}`;
      const response = await fetch(url, {
        headers: getAuthHeaders(),
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const result = await response.json();
      const data = (result.data && result.data.credentials) || result.data || [];
      setCredentials(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error('Error fetching credentials:', err);
      setError('Failed to load credential data');
    } finally {
      setLoading(false);
    }
  }, [apiBase, timeFrom]);

  useEffect(() => {
    fetchCredentials();
  }, [fetchCredentials]);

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

  if (credentials.length === 0) {
    return (
      <div className="analytics-card">
        <h3 className="analytics-card-title">Top Credentials</h3>
        <div className="analytics-empty">No credential data available</div>
      </div>
    );
  }

  return (
    <div className="analytics-card">
      <h3 className="analytics-card-title">Top Credentials</h3>
      <div className="analytics-table-wrapper">
        <table className="analytics-table">
          <thead>
            <tr>
              <th>Username</th>
              <th>Password</th>
              <th>Count</th>
              <th>Protocols</th>
            </tr>
          </thead>
          <tbody>
            {credentials.map((cred, index) => (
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
    </div>
  );
};

export default CredentialTable;
