import React, { useEffect } from 'react';
import AssetManager from '../components/AssetManager';
import useAssets from '../hooks/useAssets';
import { getCollectionState } from '../utils/dataState';

const AssetsPage = ({ role }) => {
  const { assets, loading, refreshing, error, lastUpdated, refetch } = useAssets(30000);
  const dataState = getCollectionState({ loading, error, hasData: assets.length > 0 });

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
          dataState={dataState}
          refreshing={refreshing}
          lastUpdated={lastUpdated}
        />
      </div>
    </div>
  );
};

export default AssetsPage;
