import React, { useEffect } from 'react';
import AlertList from '../components/AlertList';
import { API_BASE_URL } from '../utils/config';

const API_BASE = API_BASE_URL;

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
