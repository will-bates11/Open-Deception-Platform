import React, { useEffect } from 'react';
import AssetManager from '../components/AssetManager';
import useAssets from '../hooks/useAssets';
import useAssetActivity from '../hooks/useAssetActivity';
import useCapacity from '../hooks/useCapacity';
import { getCollectionState } from '../utils/dataState';
import { useRefreshSeconds } from '../utils/refreshPreference';

const AssetsPage = ({ role }) => {
  const refreshMs = useRefreshSeconds() * 1000;
  const { assets, loading, refreshing, error, lastUpdated, refetch } = useAssets(refreshMs);
  const { activity, error: activityError, refetch: refetchActivity } = useAssetActivity(refreshMs);
  const { capacity, error: capacityError, refetch: refetchCapacity } = useCapacity(role === 'admin', refreshMs);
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
          activity={activity}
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
