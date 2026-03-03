import React, { useState, useEffect } from 'react';
import AssetManager from '../components/AssetManager';

const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:5000';

const AssetsPage = () => {
  const [assets, setAssets] = useState([]);

  const getAuthHeaders = () => {
    const headers = {};
    const token = localStorage.getItem('auth_token');
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    return headers;
  };

  const fetchAssets = async () => {
    try {
      const response = await fetch(`${API_BASE}/assets`, {
        headers: getAuthHeaders(),
      });
      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }
      const result = await response.json();

      if (result.success && result.data) {
        let assetList = [];
        if (Array.isArray(result.data.assets)) {
          assetList = result.data.assets;
        } else if (result.data.assets_by_id && typeof result.data.assets_by_id === 'object') {
          assetList = Object.values(result.data.assets_by_id);
        } else if (!Array.isArray(result.data) && typeof result.data === 'object') {
          assetList = Object.values(result.data);
        }
        setAssets(assetList);
      }
    } catch (error) {
      console.error('Error fetching assets:', error);
    }
  };

  useEffect(() => {
    fetchAssets();
    const interval = setInterval(fetchAssets, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleAssetUpdate = () => {
    fetchAssets();
  };

  return (
    <div className="page-container">
      <div className="page-panel">
        <AssetManager
          assets={assets}
          onAssetUpdate={handleAssetUpdate}
          apiBase={API_BASE}
        />
      </div>
    </div>
  );
};

export default AssetsPage;
