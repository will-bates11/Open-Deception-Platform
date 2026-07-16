import React, { useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';

import { ThemeProvider } from './ThemeContext';
import AppShell from './components/shell/AppShell';
import ErrorBoundary from './components/ErrorBoundary';
import LoginPage from './components/LoginPage';
import AlertsPage from './pages/AlertsPage';
import AssetsPage from './pages/AssetsPage';
import DashboardPage from './pages/DashboardPage';
import DesignSystemPage from './pages/DesignSystemPage';
import SettingsPage from './pages/SettingsPage';
import { clearLoggedIn, getRole, isLoggedIn } from './utils/auth';
import { apiFetch } from './utils/api';
import './App.css';

function AppRoutes({ onLogout, role }) {
  return (
    <AppShell onLogout={onLogout} role={role}>
      <Routes>
        <Route path="/" element={<DashboardPage role={role} />} />
        <Route path="/assets" element={<AssetsPage role={role} />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/design-system" element={<DesignSystemPage />} />
      </Routes>
    </AppShell>
  );
}

function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(isLoggedIn());
  const [role, setRole] = useState(getRole());

  const handleLogin = (authenticatedRole) => {
    setRole(authenticatedRole === 'admin' ? 'admin' : 'viewer');
    setIsAuthenticated(true);
  };

  const handleLogout = async () => {
    try {
      await apiFetch('/auth/logout', { method: 'POST' });
    } catch {
      // Local logout must still complete if the API is unavailable.
    } finally {
      clearLoggedIn();
      setIsAuthenticated(false);
      setRole('viewer');
    }
  };

  return (
    <ThemeProvider>
      <BrowserRouter>
        <ErrorBoundary>
          <Routes>
            <Route
              path="/login"
              element={isAuthenticated ? <Navigate to="/" replace /> : <LoginPage onLogin={handleLogin} />}
            />
            <Route
              path="/*"
              element={isAuthenticated ? <AppRoutes onLogout={handleLogout} role={role} /> : <Navigate to="/login" replace />}
            />
          </Routes>
        </ErrorBoundary>
      </BrowserRouter>
    </ThemeProvider>
  );
}

export default App;
