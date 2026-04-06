import React from 'react';
import './SkeletonLoader.css';

const CHART_BAR_HEIGHTS = [40, 70, 55, 85, 45, 65, 30, 75];

export function SkeletonCard() {
  return (
    <div className="skeleton-card">
      <div className="skeleton-line skeleton-line--title" />
      <div className="skeleton-line skeleton-line--text" />
      <div className="skeleton-line skeleton-line--text skeleton-line--short" />
    </div>
  );
}

export function SkeletonTable({ rows = 5 }) {
  return (
    <div className="skeleton-table">
      <div className="skeleton-table__header">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="skeleton-line skeleton-line--header" />
        ))}
      </div>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="skeleton-table__row">
          {[0, 1, 2, 3].map((j) => (
            <div key={j} className="skeleton-line" />
          ))}
        </div>
      ))}
    </div>
  );
}

export function SkeletonChart() {
  return (
    <div className="skeleton-chart">
      <div className="skeleton-chart__bars">
        {CHART_BAR_HEIGHTS.map((h, i) => (
          <div key={i} className="skeleton-chart__bar" style={{ height: `${h}%` }} />
        ))}
      </div>
    </div>
  );
}
