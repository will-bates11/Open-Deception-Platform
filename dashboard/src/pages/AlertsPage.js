import React, { useEffect } from 'react';
import AlertList from '../components/AlertList';

const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:5000';

const AlertsPage = () => {
  useEffect(() => {
    document.title = 'Alerts | Open Deception Platform';
  }, []);

  return (
    <div className="page-container">
      <div className="page-panel">
        <AlertList apiBase={API_BASE} />
      </div>
    </div>
  );
};

export default AlertsPage;
