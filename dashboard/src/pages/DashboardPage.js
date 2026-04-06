import React, { useEffect } from 'react';
import Dashboard from '../components/Dashboard';

const DashboardPage = () => {
  useEffect(() => {
    document.title = 'Dashboard | Open Deception Platform';
  }, []);

  return <Dashboard />;
};

export default DashboardPage;
