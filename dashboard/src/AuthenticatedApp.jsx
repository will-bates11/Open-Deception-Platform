import React, { Suspense, lazy } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';

import AppShell from './components/shell/AppShell';

// Each route loads on demand, so opening one view does not download the
// others or the charting library used only by the overview.
const AlertsPage = lazy(() => import('./pages/AlertsPage'));
const AssetsPage = lazy(() => import('./pages/AssetsPage'));
const DashboardPage = lazy(() => import('./pages/DashboardPage'));
const DesignSystemPage = lazy(() => import('./pages/DesignSystemPage'));
const SettingsPage = lazy(() => import('./pages/SettingsPage'));

function RouteFallback() {
  return <div className="route-fallback" role="status" aria-live="polite"><span className="sr-only">Loading page</span></div>;
}

export default function AuthenticatedApp({ onLogout, session }) {
  return (
    <AppShell onLogout={onLogout} role={session.role} session={session}>
      <Suspense fallback={<RouteFallback />}>
        <Routes>
          <Route path="/" element={<DashboardPage role={session.role} />} />
          <Route path="/assets" element={<AssetsPage role={session.role} />} />
          <Route path="/alerts" element={<AlertsPage role={session.role} />} />
          <Route path="/settings" element={<SettingsPage role={session.role} username={session.username} />} />
          <Route path="/design-system" element={<DesignSystemPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </AppShell>
  );
}
