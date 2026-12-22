import React, { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import './Modal.css';

function Modal({ isOpen, onClose, title, children, className = '', initialFocusRef }) {
  const dialogRef = useRef(null);
  const restoreFocusRef = useRef(null);
  const titleId = useId();
  // The latest handler is read through a ref so that a parent re-render, which
  // passes a new function, does not re-run the effect and move focus away from
  // the field being typed in.
  const onCloseRef = useRef(onClose);
  useEffect(() => {
    onCloseRef.current = onClose;
  });

  useEffect(() => {
    if (!isOpen) return;

    const dialog = dialogRef.current;
    if (!dialog) return;
    restoreFocusRef.current = document.activeElement;
    document.body.style.overflow = 'hidden';

    const focusableSelectors =
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])';
    // Queried on each use: the content of a dialog changes while it is open.
    const focusableElements = () => Array.from(dialog.querySelectorAll(focusableSelectors));

    function trapFocus(e) {
      if (e.key !== 'Tab') return;
      const focusable = focusableElements();
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey) {
        if (document.activeElement === first) {
          e.preventDefault();
          last?.focus();
        }
      } else {
        if (document.activeElement === last) {
          e.preventDefault();
          first?.focus();
        }
      }
    }

    function handleEsc(e) {
      if (e.key === 'Escape') onCloseRef.current();
    }

    dialog.addEventListener('keydown', trapFocus);
    document.addEventListener('keydown', handleEsc);
    (initialFocusRef?.current || focusableElements()[0])?.focus();

    return () => {
      dialog.removeEventListener('keydown', trapFocus);
      document.removeEventListener('keydown', handleEsc);
      document.body.style.overflow = '';
      restoreFocusRef.current?.focus();
    };
  }, [initialFocusRef, isOpen]);

  if (!isOpen) return null;

  return (
    <div
      className="modal-backdrop"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby={title ? titleId : undefined}
    >
      <div
        ref={dialogRef}
        className={`modal${className ? ' ' + className : ''}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal__header">
          {title && (
            <h2 className="modal__title" id={titleId}>
              {title}
            </h2>
          )}
          <button className="modal__close" onClick={onClose} aria-label="Close dialog">
            <X aria-hidden="true" />
          </button>
        </div>
        <div className="modal__body">{children}</div>
      </div>
    </div>
  );
}

export default Modal;
