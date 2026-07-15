import React, { useState } from 'react';
import { useTheme } from '../ThemeContext';
import { consumeAuthMessage, setLoggedIn } from '../utils/auth';
import { API_BASE_URL } from '../utils/config';
import './LoginPage.css';

const LoginPage = ({ onLogin }) => {
  const { theme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(() => consumeAuthMessage());
  const [loading, setLoading] = useState(false);

  const API_BASE = API_BASE_URL;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const response = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });

      let data;
      try {
        data = await response.json();
      } catch {
        throw new Error('Server returned an invalid response. Please try again later.');
      }

      if (!response.ok) {
        throw new Error(data.detail || data.message || 'Login failed');
      }

      // JWT is stored in the httpOnly cookie set by the server.
      // Only set a client-side flag for routing; do not store the token here.
      setLoggedIn(data.role);
      onLogin(data.role);
    } catch (err) {
      if (err.name === 'TypeError') {
        setError('Unable to connect to the server. Please check your connection.');
      } else {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className={`login-page ${theme === 'dark' ? 'dark-theme' : ''}`}>
      <div className="login-card">
        <h1 className="login-title">Open Deception Platform</h1>
        <p className="login-subtitle">Sign in to continue</p>
        <form onSubmit={handleSubmit} className="login-form">
          {error && <div className="login-error">{error}</div>}
          <div className="login-field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Enter username"
              required
              autoFocus
            />
          </div>
          <div className="login-field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              required
            />
          </div>
          <button type="submit" className="login-button" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
};

export default LoginPage;
