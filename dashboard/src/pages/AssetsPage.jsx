import React, { useEffect } from 'react';
import AssetManager from '../components/AssetManager';
import useAssets from '../hooks/useAssets';
import useAssetActivity from '../hooks/useAssetActivity';
import useCapacity from '../hooks/useCapacity';
import { getCollectionState } from '../utils/dataState';

const AssetsPage = ({ role }) => {
  const { assets, loading, refreshing, error, lastUpdated, refetch } = useAssets(30000);
  const { events, error: activityError, refetch: refetchActivity } = useAssetActivity(30000);
  const { capacity, error: capacityError, refetch: refetchCapacity } = useCapacity(role === 'admin', 30000);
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
          events={events}
          activityError={activityError}
          capacity={capacity}
          capacityError={capacityError}
          onActivityUpdate={refetchActivity}
          onCapacityUpdate={refetchCapacity}
        />
      </div>
    </div>
  );
};

export default AssetsPage;
