import React from 'react';

const AlertList = () => {
  // For MVP, using static alerts; integration with real alerts can be added later.
  const alerts = [
    { id: 1, message: 'Sample Alert: New asset deployed.' }
  ];

  return (
    <div>
      <h2>Alerts</h2>
      <ul>
        {alerts.map(alert => (
          <li key={alert.id}>{alert.message}</li>
        ))}
      </ul>
    </div>
  );
};

export default AlertList;