import React, { useState } from 'react';
import { apiFetch, getApiErrorMessage } from '../utils/api';
import DataState from './ui/DataState';
import './AssetManager.css';

const AssetManager = ({
  assets,
  onAssetUpdate,
  canManage = false,
  dataState = { kind: assets.length > 0 ? 'ready' : 'empty', stale: false },
  refreshing = false,
  lastUpdated = null,
}) => {
  const [showDeployForm, setShowDeployForm] = useState(false);
  const [deployForm, setDeployForm] = useState({
    type: 'http',
    port: '',
    host: '0.0.0.0',
    config: {}
  });
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');
  const hasUsableData = ['ready', 'empty', 'partial'].includes(dataState.kind);
  const mutationsDisabled = loading || refreshing || dataState.stale || !hasUsableData;
  const countLabel = hasUsableData ? assets.length : 'Unavailable';

  const assetTypes = [
    { value: 'http', label: 'HTTP Honeypot', defaultPort: 8080 },
    { value: 'ftp', label: 'FTP Honeypot', defaultPort: 2121 },
    { value: 'ssh', label: 'SSH Honeypot', defaultPort: 2222 },
    { value: 'dns', label: 'DNS Honeypot', defaultPort: 5353 },
    { value: 'smtp', label: 'SMTP Honeypot', defaultPort: 2525 },
    { value: 'mysql', label: 'MySQL Honeypot', defaultPort: 3307 },
    { value: 'telnet', label: 'Telnet Honeypot', defaultPort: 2323 },
  ];

  const handleDeployFormChange = (field, value) => {
    setDeployForm(prev => ({
      ...prev,
      [field]: value
    }));
  };

  const handleTypeChange = (type) => {
    const assetType = assetTypes.find(t => t.value === type);
    setDeployForm(prev => ({
      ...prev,
      type,
      port: assetType ? assetType.defaultPort.toString() : ''
    }));
  };

  const deployAsset = async () => {
    setLoading(true);
    setMessage('');

    try {
      const config = {
        port: parseInt(deployForm.port),
        host: deployForm.host,
        ...deployForm.config
      };

      const result = await apiFetch('/assets', {
        method: 'POST',
        body: JSON.stringify({
          type: deployForm.type,
          config
        })
      });

      if (result.success) {
        setMessage(`Successfully deployed ${deployForm.type} honeypot`);
        setShowDeployForm(false);
        setDeployForm({
          type: 'http',
          port: '',
          host: '0.0.0.0',
          config: {}
        });
        onAssetUpdate();
      } else {
        setMessage(`Failed to deploy asset: ${result.message || 'Unknown error'}`);
      }
    } catch (error) {
      setMessage(`Error deploying asset: ${getApiErrorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const removeAsset = async (assetId) => {
    if (!window.confirm('Are you sure you want to remove this asset?')) {
      return;
    }

    setLoading(true);
    setMessage('');

    try {
      const result = await apiFetch(`/assets/${encodeURIComponent(assetId)}`, {
        method: 'DELETE'
      });

      if (result.success) {
        setMessage(`Successfully removed asset ${assetId}`);
        onAssetUpdate();
      } else {
        setMessage(`Failed to remove asset: ${result.message || 'Unknown error'}`);
      }
    } catch (error) {
      setMessage(`Error removing asset: ${getApiErrorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const getStatusColor = (status) => {
    switch (status) {
      case 'running': return '#4CAF50';
      case 'stopped': return '#f44336';
      case 'error': return '#FF9800';
      default: return '#9E9E9E';
    }
  };

  return (
    <div className="asset-manager">
      <div className="asset-manager-header">
        <h2>Asset Management</h2>
        <div className="asset-manager-actions">
          <button
            className="refresh-assets-btn"
            onClick={onAssetUpdate}
            disabled={loading || refreshing}
          >
            {refreshing ? 'Refreshing...' : 'Refresh assets'}
          </button>
          {canManage && (
            <button
              className="deploy-btn"
              onClick={() => setShowDeployForm(!showDeployForm)}
              disabled={mutationsDisabled}
            >
              {showDeployForm ? 'Cancel' : 'Deploy New Asset'}
            </button>
          )}
        </div>
      </div>

      {message && (
        <div className={`message ${message.includes('Successfully') ? 'success' : 'error'}`}>
          {message}
        </div>
      )}

      {canManage && showDeployForm && (
        <div className="deploy-form">
          <h3>Deploy New Honeypot</h3>
          
          <div className="form-group">
            <label>Type:</label>
            <select 
              value={deployForm.type}
              onChange={(e) => handleTypeChange(e.target.value)}
            >
              {assetTypes.map(type => (
                <option key={type.value} value={type.value}>
                  {type.label}
                </option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label>Port:</label>
            <input
              type="number"
              value={deployForm.port}
              onChange={(e) => handleDeployFormChange('port', e.target.value)}
              placeholder="Port number"
              min="1"
              max="65535"
            />
          </div>

          <div className="form-group">
            <label>Host:</label>
            <input
              type="text"
              value={deployForm.host}
              onChange={(e) => handleDeployFormChange('host', e.target.value)}
              placeholder="0.0.0.0"
            />
          </div>

          <div className="form-actions">
            <button 
              className="deploy-submit-btn"
              onClick={deployAsset}
              disabled={mutationsDisabled || !deployForm.port}
            >
              {loading ? 'Deploying...' : 'Deploy'}
            </button>
            <button 
              className="cancel-btn"
              onClick={() => setShowDeployForm(false)}
              disabled={loading}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className="assets-list">
        <div className="assets-list-header">
          <h3>Deployed Assets ({countLabel})</h3>
          {lastUpdated && (
            <span className="assets-last-updated">
              Last updated {new Date(lastUpdated).toLocaleTimeString()}
            </span>
          )}
        </div>

        {dataState.kind === 'partial' && (
          <DataState state={dataState} onRetry={onAssetUpdate} compact />
        )}

        {!hasUsableData ? (
          <DataState state={dataState} onRetry={onAssetUpdate} />
        ) : dataState.kind === 'empty' ? (
          <DataState
            state={dataState}
            onRetry={onAssetUpdate}
            emptyTitle="No assets deployed"
            emptyDescription="Deploy a honeypot when you are ready to begin monitoring."
          />
        ) : (
          <div className="assets-grid">
            {assets.map(asset => (
              <div key={asset.id} className="asset-card">
                <div className="asset-header">
                  <h4>{(asset.type || 'Unknown').toUpperCase()} Honeypot</h4>
                  <div 
                    className="status-indicator"
                    style={{ backgroundColor: getStatusColor(asset.status) }}
                  >
                    {asset.status}
                  </div>
                </div>
                
                <div className="asset-details">
                  <div className="detail-row">
                    <span className="label">ID:</span>
                    <span className="value">{asset.id}</span>
                  </div>
                  <div className="detail-row">
                    <span className="label">Port:</span>
                    <span className="value">{asset.config?.port || 'N/A'}</span>
                  </div>
                  <div className="detail-row">
                    <span className="label">Host:</span>
                    <span className="value">{asset.config?.host || 'N/A'}</span>
                  </div>
                  <div className="detail-row">
                    <span className="label">Created:</span>
                    <span className="value">
                      {asset.created_at ? new Date(asset.created_at).toLocaleString() : 'N/A'}
                    </span>
                  </div>
                </div>

                {canManage && (
                  <div className="asset-actions">
                    <button
                      className="remove-btn"
                      onClick={() => removeAsset(asset.id)}
                      disabled={mutationsDisabled}
                    >
                      Remove
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default AssetManager;
