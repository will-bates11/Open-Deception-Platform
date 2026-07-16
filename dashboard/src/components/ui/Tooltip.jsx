import React, { useId } from 'react';
import './Tooltip.css';

export default function Tooltip({ content, children }) {
  const id = useId();
  return (
    <span className="tooltip">
      {React.cloneElement(children, { 'aria-describedby': id })}
      <span className="tooltip__content" id={id} role="tooltip">{content}</span>
    </span>
  );
}
