import React from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import App from './App';
import { applyDisplayPreferences } from './utils/preferences';

// Density is applied before the first render so the layout does not shift.
applyDisplayPreferences();

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
