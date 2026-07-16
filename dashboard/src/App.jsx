import React, { useCallback, useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';

import { ThemeProvider } from './ThemeContext';
import AppShell from './components/shell/AppShell';
import ErrorBoundary from './components/ErrorBoundary';
import LoginPage from './components/LoginPage';
import AlertsPage from './pages/AlertsPage';
import AssetsPage from './pages/AssetsPage';
import DashboardPage from './pages/DashboardPage';
import DesignSystemPage from './pages/DesignSystemPage';
import SettingsPage from './pages/SettingsPage';
import { clearObservedSession, consumeReturnPath, hasObservedSession, loadSession, sanitizeReturnPath, setAuthMessage, setReturnPath } from './utils/auth';
import { apiFetch, SESSION_EXPIRED_MESSAGE } from './utils/api';
import './App.css';

function SessionStatus({ unavailable = false, onRetry }) {
  return (
    <main className="session-status" aria-labelledby="session-status-title">
      <div className="session-status__mark" aria-hidden="true"><ShieldCheck /></div>
      <h1 id="session-status-title">{unavailable ? 'Session verification unavailable' : 'Verifying secure session'}</h1>
      <p>{unavailable ? 'The platform could not confirm your access. Check the connection and try again.' : 'Confirming your encrypted browser session with the platform.'}</p>
      {unavailable && (
        <button type="button" onClick={onRetry}>Try again</button>
      )}
    </main>
  );
}

function AppRoutes({ onLogout, session }) {
  return (
    <AppShell onLogout={onLogout} role={session.role} session={session}>
      <Routes>
        <Route path="/" element={<DashboardPage role={session.role} />} />
        <Route path="/assets" element={<AssetsPage role={session.role} />} />
        <Route path="/alerts" element={<AlertsPage role={session.role} />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/design-system" element={<DesignSystemPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}

function ProtectedRoutes({ auth, onLogout, onRetry }) {
  const location = useLocation();

  useEffect(() => {
    if (auth.status === 'anonymous') setReturnPath(`${location.pathname}${location.search}${location.hash}`);
  }, [auth.status, location.hash, location.pathname, location.search]);

  if (auth.status === 'checking') return <SessionStatus />;
  if (auth.status === 'unavailable') return <SessionStatus unavailable onRetry={onRetry} />;
  if (auth.status === 'anonymous') return <Navigate to="/login" replace state={{ from: location }} />;
  return <AppRoutes onLogout={onLogout} session={auth.session} />;
}

function LoginRoute({ auth, onLogin }) {
  const location = useLocation();

  if (auth.status === 'checking') return <SessionStatus />;
  if (auth.status === 'authenticated') return <Navigate to={auth.returnPath || '/'} replace />;

  const handleLogin = (session) => {
    const locationReturn = location.state?.from
      ? `${location.state.from.pathname}${location.state.from.search || ''}${location.state.from.hash || ''}`
      : '/';
    const returnPath = consumeReturnPath(sanitizeReturnPath(locationReturn));
    onLogin(session, returnPath);
  };

  return <LoginPage onLogin={handleLogin} />;
}

function AppContent() {
  const [auth, setAuth] = useState({ status: 'checking', session: null });

  const verifySession = useCallback(async () => {
    setAuth((current) => ({ ...current, status: 'checking' }));
    try {
      const session = await loadSession();
      if (!session && hasObservedSession()) setAuthMessage(SESSION_EXPIRED_MESSAGE);
      setAuth(session ? { status: 'authenticated', session } : { status: 'anonymous', session: null });
    } catch {
      setAuth({ status: 'unavailable', session: null });
    }
  }, []);

  useEffect(() => {
    verifySession();
  }, [verifySession]);

  const handleLogout = async () => {
    let revoked = true;
    try {
      await apiFetch('/auth/logout', { method: 'POST' });
    } catch {
      revoked = false;
    } finally {
      if (!revoked) setAuthMessage('You were signed out locally, but the server could not confirm session revocation.');
      clearObservedSession();
      setAuth({ status: 'anonymous', session: null });
    }
  };

  return (
    <Routes>
      <Route path="/login" element={<LoginRoute auth={auth} onLogin={(session, returnPath) => setAuth({ status: 'authenticated', session, returnPath })} />} />
      <Route path="/*" element={<ProtectedRoutes auth={auth} onLogout={handleLogout} onRetry={verifySession} />} />
    </Routes>
  );
}

function App() {
  return (
    <ThemeProvider>
      <BrowserRouter>
        <ErrorBoundary>
          <AppContent />
        </ErrorBoundary>
      </BrowserRouter>
    </ThemeProvider>
  );
}

export default App;
