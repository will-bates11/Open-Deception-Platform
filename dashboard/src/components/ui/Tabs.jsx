import React, { useId } from 'react';
import './Tabs.css';

export default function Tabs({ tabs, activeId, onChange, label }) {
  const groupId = useId();
  const active = tabs.find((tab) => tab.id === activeId) || tabs[0];

  const handleKeyDown = (event, index) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    let next = index;
    if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
    if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
    if (event.key === 'Home') next = 0;
    if (event.key === 'End') next = tabs.length - 1;
    onChange(tabs[next].id);
    event.currentTarget.parentElement.children[next].focus();
  };

  return (
    <div className="tabs">
      <div className="tabs__list" role="tablist" aria-label={label}>
        {tabs.map((tab, index) => (
          <button
            key={tab.id}
            id={`${groupId}-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={active.id === tab.id}
            aria-controls={`${groupId}-panel-${tab.id}`}
            tabIndex={active.id === tab.id ? 0 : -1}
            onClick={() => onChange(tab.id)}
            onKeyDown={(event) => handleKeyDown(event, index)}
          >
            {tab.label}
          </button>
        ))}
      </div>
      <div
        id={`${groupId}-panel-${active.id}`}
        className="tabs__panel"
        role="tabpanel"
        aria-labelledby={`${groupId}-tab-${active.id}`}
      >
        {active.content}
      </div>
    </div>
  );
}
