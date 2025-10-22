import React from 'react';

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
        <div style={styles.container} className={isDark ? 'dark-theme' : ''}>
          <div style={styles.card}>
            <div style={styles.icon}>&#9888;</div>
            <h1 style={styles.heading}>Something went wrong</h1>
            <p style={styles.message}>
              {this.state.error?.message || 'An unexpected error occurred.'}
            </p>
            <div style={styles.buttonGroup}>
              <button
                style={styles.tryAgainButton}
                onClick={() => this.setState({ hasError: false, error: null })}
                onMouseOver={(e) => {
                  e.currentTarget.style.opacity = '0.9';
                }}
                onMouseOut={(e) => {
                  e.currentTarget.style.opacity = '1';
                }}
              >
                Try Again
              </button>
              <button
                style={styles.button}
                onClick={() => window.location.reload()}
                onMouseOver={(e) => {
                  e.currentTarget.style.opacity = '0.9';
                }}
                onMouseOut={(e) => {
                  e.currentTarget.style.opacity = '1';
                }}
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

const styles = {
  container: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    minHeight: '100vh',
    backgroundColor: 'var(--bg-primary)',
    padding: '1rem',
  },
  card: {
    backgroundColor: 'var(--bg-card)',
    color: 'var(--text-primary)',
    borderRadius: '8px',
    padding: '2.5rem',
    maxWidth: '480px',
    width: '100%',
    textAlign: 'center',
    boxShadow: '0 4px 24px var(--shadow-color)',
    border: '1px solid var(--border-color)',
  },
  icon: {
    fontSize: '3rem',
    marginBottom: '1rem',
    color: '#e74c3c',
  },
  heading: {
    margin: '0 0 0.75rem 0',
    fontSize: '1.5rem',
    fontWeight: '600',
    color: 'var(--text-primary)',
  },
  message: {
    margin: '0 0 1.5rem 0',
    fontSize: '0.95rem',
    color: 'var(--text-secondary)',
    lineHeight: '1.5',
  },
  buttonGroup: {
    display: 'flex',
    gap: '0.75rem',
    justifyContent: 'center',
  },
  tryAgainButton: {
    backgroundColor: 'var(--bg-card)',
    color: 'var(--text-primary)',
    border: '1px solid var(--border-color)',
    borderRadius: '6px',
    padding: '0.75rem 1.5rem',
    fontSize: '0.95rem',
    fontWeight: '500',
    cursor: 'pointer',
    transition: 'opacity 0.2s ease',
  },
  button: {
    backgroundColor: '#e74c3c',
    color: '#ffffff',
    border: 'none',
    borderRadius: '6px',
    padding: '0.75rem 1.5rem',
    fontSize: '0.95rem',
    fontWeight: '500',
    cursor: 'pointer',
    transition: 'opacity 0.2s ease',
  },
};

export default ErrorBoundary;
