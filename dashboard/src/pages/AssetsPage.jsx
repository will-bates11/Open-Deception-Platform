import React, { useEffect } from 'react';
import AssetManager from '../components/AssetManager';
import useAssets from '../hooks/useAssets';

const AssetsPage = ({ role }) => {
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
          canManage={role === 'admin'}
        />
      </div>
    </div>
  );
};

export default AssetsPage;
