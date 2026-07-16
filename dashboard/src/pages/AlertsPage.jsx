import React, { useEffect } from 'react';
import AlertList from '../components/AlertList';

const AlertsPage = ({ role }) => {
  useEffect(() => {
    document.title = 'Alerts | Open Deception Platform';
  }, []);

  return (
    <div className="page-container">
      <div className="page-panel">
        <AlertList role={role} />
      </div>
    </div>
  );
};

export default AlertsPage;
