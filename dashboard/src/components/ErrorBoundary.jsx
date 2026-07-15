import React from 'react';
import './ErrorBoundary.css';

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    console.error('ErrorBoundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      const isDark = localStorage.getItem('theme') === 'dark';
      return (
        <div className={`error-boundary${isDark ? ' dark-theme' : ''}`}>
          <div className="error-boundary__card">
            <div className="error-boundary__icon">&#9888;</div>
            <h1 className="error-boundary__heading">Something went wrong</h1>
            <p className="error-boundary__message">
              {this.state.error?.message || 'An unexpected error occurred.'}
            </p>
            <div className="error-boundary__actions">
              <button
                className="error-boundary__btn error-boundary__btn--secondary"
                onClick={() => this.setState({ hasError: false, error: null })}
              >
                Try Again
              </button>
              <button
                className="error-boundary__btn error-boundary__btn--danger"
                onClick={() => window.location.reload()}
              >
                Reload Page
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

export default ErrorBoundary;
