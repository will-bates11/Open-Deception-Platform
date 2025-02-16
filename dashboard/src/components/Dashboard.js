import React, { useState, useEffect } from 'react';
import AlertList from './AlertList';

const Dashboard = () => {
  const [assets, setAssets] = useState([]);

  useEffect(() => {
    fetch('/api/assets')
      .then(response => response.json())
      .then(data => setAssets(data))
      .catch(error => console.error('Error fetching assets:', error));
  }, []);

  return (
    <div>
      <h2>Deployed Assets</h2>
      <ul>
        {assets.map(asset => (
          <li key={asset.id}>
            {asset.type} - {asset.status}
          </li>
        ))}
      </ul>
      <AlertList />
    </div>
  );
};

export default Dashboard;