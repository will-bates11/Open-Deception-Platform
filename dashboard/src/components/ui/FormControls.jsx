import React, { useId } from 'react';
import './FormControls.css';

export function Field({ label, hint, error, required = false, children, className = '' }) {
  const id = useId();
  const controlId = children.props.id || `field-${id}`;
  const hintId = hint ? `${controlId}-hint` : undefined;
  const errorId = error ? `${controlId}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(' ') || undefined;

  return (
    <div className={`field${error ? ' field--error' : ''}${className ? ` ${className}` : ''}`}>
      <label className="field__label" htmlFor={controlId}>
        {label}
        {required && <span className="field__required" aria-hidden="true">*</span>}
      </label>
      {React.cloneElement(children, {
        id: controlId,
        required,
        'aria-invalid': error ? 'true' : undefined,
        'aria-describedby': describedBy,
      })}
      {hint && <span className="field__hint" id={hintId}>{hint}</span>}
      {error && <span className="field__error" id={errorId}>{error}</span>}
    </div>
  );
}

export const Input = React.forwardRef(function Input({ className = '', ...props }, ref) {
  return <input ref={ref} className={`control${className ? ` ${className}` : ''}`} {...props} />;
});

export const Select = React.forwardRef(function Select({ className = '', children, ...props }, ref) {
  return <select ref={ref} className={`control control--select${className ? ` ${className}` : ''}`} {...props}>{children}</select>;
});

export const Textarea = React.forwardRef(function Textarea({ className = '', ...props }, ref) {
  return <textarea ref={ref} className={`control control--textarea${className ? ` ${className}` : ''}`} {...props} />;
});

export function Switch({ checked, onChange, label, description, disabled = false, id }) {
  const generatedId = useId();
  const controlId = id || `switch-${generatedId}`;
  return (
    <label className={`switch${disabled ? ' switch--disabled' : ''}`} htmlFor={controlId}>
      <input id={controlId} type="checkbox" role="switch" checked={checked} onChange={onChange} disabled={disabled} />
      <span className="switch__track" aria-hidden="true"><span className="switch__thumb" /></span>
      <span className="switch__copy">
        <span className="switch__label">{label}</span>
        {description && <span className="switch__description">{description}</span>}
      </span>
    </label>
  );
}
