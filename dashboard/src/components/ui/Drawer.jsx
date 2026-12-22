import React, { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import './Drawer.css';

const FOCUSABLE = 'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])';

export default function Drawer({ isOpen, onClose, title, children, side = 'right' }) {
  const titleId = useId();
  const drawerRef = useRef(null);
  const restoreFocusRef = useRef(null);
  // The latest handler is read through a ref so that a parent re-render does
  // not re-run the effect and move focus back to the first control.
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  });

  useEffect(() => {
    if (!isOpen) return undefined;
    restoreFocusRef.current = document.activeElement;
    const drawer = drawerRef.current;
    // Queried on each use: the content of a drawer changes while it is open.
    const focusableElements = () => Array.from(drawer?.querySelectorAll(FOCUSABLE) || []);
    focusableElements()[0]?.focus();
    document.body.style.overflow = 'hidden';

    const handleKeyDown = (event) => {
      if (event.key === 'Escape') onCloseRef.current();
      if (event.key !== 'Tab') return;
      const focusable = focusableElements();
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = '';
      restoreFocusRef.current?.focus();
    };
  }, [isOpen]);

  if (!isOpen) return null;

  return (
    <div className="drawer-layer">
      <button type="button" className="drawer-backdrop" onClick={onClose} aria-label="Close drawer" />
      <aside ref={drawerRef} className={`drawer drawer--${side}`} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <header className="drawer__header">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="drawer__close" onClick={onClose} aria-label="Close drawer panel">
            <X aria-hidden="true" />
          </button>
        </header>
        <div className="drawer__body">{children}</div>
      </aside>
    </div>
  );
}
