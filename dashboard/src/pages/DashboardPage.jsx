import React, { useEffect } from 'react';
import Dashboard from '../components/Dashboard';

const DashboardPage = ({ role }) => {
  useEffect(() => {
    document.title = 'Dashboard | Open Deception Platform';
  }, []);

  return <Dashboard role={role} />;
};

export default DashboardPage;
