import React from 'react';
import './DataTable.css';

export default function DataTable({ caption, columns, rows, getRowKey = (_, index) => index, compact = false }) {
  return (
    <div className="data-table-wrap" tabIndex="0" role="region" aria-label={caption}>
      <table className={`data-table${compact ? ' data-table--compact' : ''}`}>
        <caption>{caption}</caption>
        <thead>
          <tr>{columns.map((column) => <th key={column.key} scope="col">{column.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={getRowKey(row, index)}>
              {columns.map((column) => <td key={column.key}>{column.render ? column.render(row) : row[column.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
