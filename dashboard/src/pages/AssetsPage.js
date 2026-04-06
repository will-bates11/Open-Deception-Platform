import React, { useEffect } from 'react';
import AssetManager from '../components/AssetManager';
import useAssets from '../hooks/useAssets';

const AssetsPage = () => {
  const { assets, refetch } = useAssets(30000);

  useEffect(() => {
    document.title = 'Assets | Open Deception Platform';
  }, []);

  return (
    <div className="page-container">
      <div className="page-panel">
        <AssetManager
          assets={assets}
          onAssetUpdate={refetch}
          apiBase={process.env.REACT_APP_API_URL || 'http://localhost:5000'}
        />
      </div>
    </div>
  );
};

export default AssetsPage;
