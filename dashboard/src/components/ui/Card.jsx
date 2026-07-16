import React from 'react';
import './Card.css';

export default function Card({ title, description, actions, children, className = '', elevated = false }) {
  return (
    <section className={`ui-card${elevated ? ' ui-card--elevated' : ''}${className ? ` ${className}` : ''}`}>
      {(title || description || actions) && (
        <header className="ui-card__header">
          <div>
            {title && <h3 className="ui-card__title">{title}</h3>}
            {description && <p className="ui-card__description">{description}</p>}
          </div>
          {actions && <div className="ui-card__actions">{actions}</div>}
        </header>
      )}
      <div className="ui-card__body">{children}</div>
    </section>
  );
}
