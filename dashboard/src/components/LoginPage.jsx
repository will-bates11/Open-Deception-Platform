import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Moon,
  ShieldCheck,
  Sun,
  TriangleAlert,
} from 'lucide-react';

import { useTheme } from '../ThemeContext';
import { consumeAuthMessage, loadSession } from '../utils/auth';
import { API_BASE_URL, getEnvironmentLabel, hasInsecureProductionTransport } from '../utils/config';
import { discardBody } from '../utils/http';
import './LoginPage.css';

const messageForResponse = (status) => {
  if (status === 401) return 'The username or password is incorrect.';
  if (status === 429) return 'Too many sign-in attempts. Wait one minute, then try again.';
  if (status >= 500) return 'The platform is unavailable. Try again shortly or contact an administrator.';
  return 'The sign-in request could not be completed. Check the fields and try again.';
};

const LoginPage = ({ onLogin }) => {
  const { theme, toggleTheme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [passwordVisible, setPasswordVisible] = useState(false);
  const [error, setError] = useState(() => consumeAuthMessage());
  const [loading, setLoading] = useState(false);
  const errorRef = useRef(null);
  const environment = getEnvironmentLabel();
  const insecureProduction = hasInsecureProductionTransport();

  useEffect(() => {
    if (error) errorRef.current?.focus();
  }, [error]);

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (insecureProduction) return;
    setError('');
    setLoading(true);

    try {
      const response = await fetch(`${API_BASE_URL}/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });

      if (!response.ok) {
        discardBody(response);
        setPassword('');
        throw new Error(messageForResponse(response.status));
      }

      await response.json().catch(() => {
        throw new Error('The platform returned an invalid sign-in response. Try again shortly.');
      });
      const session = await loadSession();
      if (!session) throw new Error('Sign-in succeeded, but the secure session could not be verified.');
      onLogin(session);
    } catch (requestError) {
      if (requestError.name === 'TypeError') {
        setError('The platform is offline or unreachable. Check your connection and try again.');
      } else {
        setError(requestError.message);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="login-page">
      <section className="login-context" aria-labelledby="product-name">
        <div className="login-context__content">
          <div className="login-brand">
            <span className="login-brand__mark" aria-hidden="true"><ShieldCheck /></span>
            <span><strong id="product-name">Open Deception</strong><small>Platform</small></span>
          </div>
          <div className="login-context__hero">
            <span className="login-kicker"><Activity aria-hidden="true" />Operator access</span>
            <h1>Defend with clarity.<br />Respond with confidence.</h1>
            <p>Securely access deception coverage, adversary activity, and platform operations from one focused workspace.</p>
          </div>
          <ul className="login-assurances" aria-label="Platform security assurances">
            <li><ShieldCheck aria-hidden="true" /><span><strong>HTTP-only sessions</strong><small>Credentials and session tokens stay out of browser storage.</small></span></li>
            <li><Activity aria-hidden="true" /><span><strong>Server-authorized access</strong><small>Role and session status are verified before protected routes load.</small></span></li>
          </ul>
        </div>
        <p className="login-context__footer">Authorized operators only. Activity may be monitored and audited.</p>
      </section>

      <section className="login-access" aria-labelledby="sign-in-title">
        <header className="login-access__topbar">
          <span className="login-environment"><span aria-hidden="true" />{environment} environment</span>
          <button type="button" className="login-theme" onClick={toggleTheme} aria-label={`Use ${theme === 'dark' ? 'light' : 'dark'} theme`}>
            {theme === 'dark' ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
          </button>
        </header>

        <div className="login-card">
          <div className="login-card__heading">
            <span className="login-card__icon" aria-hidden="true"><ShieldCheck /></span>
            <div><h2 id="sign-in-title">Sign in to your workspace</h2><p>Use your assigned operator credentials.</p></div>
          </div>

          {insecureProduction && (
            <div className="login-notice login-notice--warning" role="alert">
              <TriangleAlert aria-hidden="true" />
              <span><strong>Insecure production connection</strong>Sign-in is disabled until the dashboard and API are served over HTTPS.</span>
            </div>
          )}
          {error && (
            <div ref={errorRef} className="login-notice login-notice--error" role="alert" tabIndex="-1">
              <TriangleAlert aria-hidden="true" /><span><strong>Unable to sign in</strong>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="login-form">
            <div className="login-field">
              <label htmlFor="username">Username</label>
              <input id="username" type="text" value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" autoCapitalize="none" spellCheck="false" required autoFocus disabled={insecureProduction || loading} />
            </div>
            <div className="login-field">
              <label htmlFor="password">Password</label>
              <div className="login-password">
                <input id="password" type={passwordVisible ? 'text' : 'password'} value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required disabled={insecureProduction || loading} />
                <button type="button" onClick={() => setPasswordVisible((visible) => !visible)} aria-label={passwordVisible ? 'Hide password' : 'Show password'} aria-pressed={passwordVisible} disabled={insecureProduction || loading}>
                  {passwordVisible ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>
            <button type="submit" className="login-submit" disabled={insecureProduction || loading}>
              {loading ? <><span className="login-submit__spinner" aria-hidden="true" />Verifying secure session</> : <>Sign in securely<span aria-hidden="true">→</span></>}
            </button>
          </form>

          <p className="login-support">Need access or having trouble? Contact your platform administrator.</p>
        </div>
      </section>
    </main>
  );
};

export default LoginPage;
