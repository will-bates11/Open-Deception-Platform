import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ToastProvider } from '../ui/Toast';
import { useRefreshSeconds } from '../../utils/refreshPreference';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  Check,
  ChevronDown,
  ChevronsLeft,
  ChevronsRight,
  Command,
  LayoutDashboard,
  Menu,
  Moon,
  Radio,
  Search,
  ServerCog,
  Settings,
  Shield,
  Sun,
  UserRound,
  X,
} from 'lucide-react';

import { useTheme } from '../../ThemeContext';
import { apiFetch } from '../../utils/api';
import { getEnvironmentLabel } from '../../utils/config';
import Modal from '../ui/Modal';
import './AppShell.css';

const ROUTES = [
  {
    path: '/',
    label: 'Dashboard',
    title: 'Dashboard Overview',
    description: 'Monitor active deception coverage and the latest adversary activity.',
    icon: LayoutDashboard,
    keywords: 'overview analytics posture activity',
  },
  {
    path: '/assets',
    label: 'Assets',
    title: 'Asset Management',
    description: 'Deploy, inspect, and maintain deception assets across the platform.',
    icon: ServerCog,
    keywords: 'honeypots deploy lifecycle listeners',
  },
  {
    path: '/alerts',
    label: 'Alerts',
    title: 'Recent Alerts',
    description: 'Triage events and investigate activity captured by deception assets.',
    icon: Bell,
    keywords: 'events investigate incidents activity',
  },
  {
    path: '/settings',
    label: 'Settings',
    title: 'Settings',
    description: 'Personal preferences, platform health, integrations, and accounts.',
    icon: Settings,
    keywords: 'administration health preferences theme users accounts plugins integrations siem password',
  },
  {
    path: '/design-system',
    label: 'Design System',
    title: 'Design System',
    description: 'Review the approved visual and interaction foundation.',
    icon: Shield,
    keywords: 'components tokens accessibility reference',
    utility: true,
  },
];

const NAV_ROUTES = ROUTES.filter((route) => !route.utility);

function NavigationLinks({ onNavigate }) {
  return (
    <ul className="shell-nav__list" role="list">
      {NAV_ROUTES.map(({ path, label, icon: Icon }) => (
        <li key={path}>
          <NavLink
            to={path}
            end={path === '/'}
            className={({ isActive }) => `shell-nav__link${isActive ? ' shell-nav__link--active' : ''}`}
            onClick={onNavigate}
          >
            {({ isActive }) => (
              <>
                <Icon className="shell-nav__icon" aria-hidden="true" />
                <span className="shell-nav__label">{label}</span>
                {isActive && <Check className="shell-nav__active-mark" aria-hidden="true" />}
              </>
            )}
          </NavLink>
        </li>
      ))}
    </ul>
  );
}

function ProductIdentity({ compact = false }) {
  return (
    <div className="shell-identity">
      <span className="shell-identity__mark" aria-hidden="true"><Shield /></span>
      <span className="shell-identity__copy">
        <strong>Open Deception</strong>
        <span>Platform</span>
      </span>
      {!compact && <span className="shell-environment">{getEnvironmentLabel()}</span>}
    </div>
  );
}

function Shell({ children, onLogout, role, session }) {
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();
  const refreshSeconds = useRefreshSeconds();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('shell_nav_collapsed') === 'true');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [userOpen, setUserOpen] = useState(false);
  const [systemStatus, setSystemStatus] = useState('checking');
  const mainRef = useRef(null);
  const previousPathRef = useRef(location.pathname);
  const mobileTriggerRef = useRef(null);
  const mobilePanelRef = useRef(null);
  const commandInputRef = useRef(null);
  const userMenuRef = useRef(null);

  const route = ROUTES.find((item) => item.path === location.pathname) || {
    label: 'Page',
    title: 'Open Deception Platform',
    description: 'Operator workspace',
  };

  const filteredRoutes = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    if (!normalized) return ROUTES;
    return ROUTES.filter((item) => `${item.label} ${item.title} ${item.keywords}`.toLowerCase().includes(normalized));
  }, [query]);

  useEffect(() => {
    localStorage.setItem('shell_nav_collapsed', String(collapsed));
  }, [collapsed]);

  useEffect(() => {
    if (previousPathRef.current !== location.pathname) {
      previousPathRef.current = location.pathname;
      setMobileOpen(false);
      setUserOpen(false);
      mainRef.current?.focus();
    }
  }, [location.pathname]);

  useEffect(() => {
    const checkHealth = async () => {
      try {
        const response = await apiFetch('/health');
        setSystemStatus(response.status === 'healthy' ? 'online' : 'degraded');
      } catch {
        setSystemStatus('offline');
      }
    };
    checkHealth();
    const interval = window.setInterval(checkHealth, refreshSeconds * 1000);
    return () => {
      window.clearInterval(interval);
    };
  }, [refreshSeconds]);

  useEffect(() => {
    const openCommand = (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCommandOpen(true);
      }
    };
    document.addEventListener('keydown', openCommand);
    return () => document.removeEventListener('keydown', openCommand);
  }, []);

  useEffect(() => {
    if (!mobileOpen) return undefined;
    const panel = mobilePanelRef.current;
    const trigger = mobileTriggerRef.current;
    const focusable = Array.from(panel?.querySelectorAll('a, button, [tabindex]:not([tabindex="-1"])') || []);
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    first?.focus();
    document.body.style.overflow = 'hidden';

    const handleKeyDown = (event) => {
      if (event.key === 'Escape') setMobileOpen(false);
      if (event.key !== 'Tab' || focusable.length === 0) return;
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
      trigger?.focus();
    };
  }, [mobileOpen]);

  useEffect(() => {
    if (!userOpen) return undefined;
    const close = (event) => {
      if (event.key === 'Escape' || !userMenuRef.current?.contains(event.target)) setUserOpen(false);
    };
    document.addEventListener('keydown', close);
    document.addEventListener('pointerdown', close);
    return () => {
      document.removeEventListener('keydown', close);
      document.removeEventListener('pointerdown', close);
    };
  }, [userOpen]);

  const closeCommand = () => {
    setCommandOpen(false);
    setQuery('');
  };

  const selectCommand = (path) => {
    closeCommand();
    navigate(path);
  };

  const statusLabel = {
    checking: 'Checking system',
    online: 'System online',
    degraded: 'System degraded',
    offline: 'System offline',
  }[systemStatus];

  return (
    <div className={`app-shell${collapsed ? ' app-shell--collapsed' : ''}`}>
      <a className="skip-link" href="#main-content">Skip to main content</a>

      <aside className="shell-sidebar" aria-label="Primary navigation">
        <ProductIdentity compact={collapsed} />
        <nav className="shell-nav" aria-label="Primary">
          <span className="shell-nav__section">Workspace</span>
          <NavigationLinks />
        </nav>
        <div className="shell-sidebar__footer">
          <button
            type="button"
            className="shell-collapse"
            onClick={() => setCollapsed((value) => !value)}
            aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}
          >
            {collapsed ? <ChevronsRight aria-hidden="true" /> : <ChevronsLeft aria-hidden="true" />}
            <span>{collapsed ? 'Expand' : 'Collapse'}</span>
          </button>
        </div>
      </aside>

      <header className="shell-topbar">
        <button
          ref={mobileTriggerRef}
          type="button"
          className="shell-icon-button shell-mobile-trigger"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation menu"
          aria-expanded={mobileOpen}
          aria-controls="mobile-navigation"
        >
          <Menu aria-hidden="true" />
        </button>
        <div className="shell-topbar__identity"><ProductIdentity /></div>
        <nav className="shell-breadcrumbs" aria-label="Breadcrumb">
          <ol>
            <li><NavLink to="/">Workspace</NavLink></li>
            {route.path !== '/' && <li aria-current="page">{route.label}</li>}
          </ol>
        </nav>
        <div className="shell-topbar__actions">
          <button type="button" className="shell-command-trigger" onClick={() => setCommandOpen(true)} aria-keyshortcuts="Control+K">
            <Search aria-hidden="true" />
            <span>Search or jump to</span>
            <kbd>Ctrl K</kbd>
          </button>
          <NavLink className={`shell-status shell-status--${systemStatus}`} to="/settings" aria-label={`${statusLabel}, open settings`}>
            <Radio aria-hidden="true" />
            <span>{statusLabel}</span>
          </NavLink>
          <button type="button" className="shell-icon-button" onClick={toggleTheme} aria-label={`Use ${theme === 'dark' ? 'light' : 'dark'} theme`}>
            {theme === 'dark' ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
          </button>
          <div className="shell-user" ref={userMenuRef}>
            <button
              type="button"
              className="shell-user__trigger"
              onClick={() => setUserOpen((value) => !value)}
              aria-expanded={userOpen}
              aria-haspopup="menu"
            >
              <span className="shell-user__avatar" aria-hidden="true">{role === 'admin' ? 'AD' : 'VW'}</span>
              <span className="shell-user__copy"><strong>{role === 'admin' ? 'Administrator' : 'Viewer'}</strong>{' '}<span>{session?.username || 'Active session'}</span></span>
              <span className="sr-only">session menu</span>
              <ChevronDown aria-hidden="true" />
            </button>
            {userOpen && (
              <div className="shell-user__menu" role="menu">
                <div className="shell-user__summary">
                  <UserRound aria-hidden="true" />
                  <span><strong>{session?.username || (role === 'admin' ? 'Administrator' : 'Viewer')}</strong><small>{role === 'admin' ? 'Administrator, full platform access' : 'Viewer, read-only access'}</small></span>
                </div>
                <button type="button" role="menuitem" onClick={toggleTheme}>{theme === 'dark' ? <Sun /> : <Moon />}Use {theme === 'dark' ? 'light' : 'dark'} theme</button>
                <button type="button" role="menuitem" onClick={onLogout}>Log out</button>
              </div>
            )}
          </div>
        </div>
      </header>

      {mobileOpen && (
        <div className="shell-mobile-layer">
          <button type="button" className="shell-mobile-backdrop" onClick={() => setMobileOpen(false)} aria-label="Close navigation menu" />
          <aside id="mobile-navigation" ref={mobilePanelRef} className="shell-mobile-panel" role="dialog" aria-modal="true" aria-labelledby="mobile-navigation-title">
            <header>
              <ProductIdentity />
              <button type="button" className="shell-icon-button" onClick={() => setMobileOpen(false)} aria-label="Close navigation panel"><X aria-hidden="true" /></button>
            </header>
            <h2 id="mobile-navigation-title">Navigation</h2>
            <nav aria-label="Mobile primary"><NavigationLinks onNavigate={() => setMobileOpen(false)} /></nav>
            <div className="shell-mobile-panel__footer">
              <span><UserRound aria-hidden="true" />{session?.username || (role === 'admin' ? 'Administrator' : 'Viewer')} · {role === 'admin' ? 'Administrator' : 'Viewer'}</span>
              <button type="button" onClick={onLogout}>Log out</button>
            </div>
          </aside>
        </div>
      )}

      <main id="main-content" ref={mainRef} className="shell-main" tabIndex="-1">
        <header className="shell-page-header">
          <div>
            <span className="shell-page-header__eyebrow">Operator workspace</span>
            <h1>{route.title}</h1>
            <p>{route.description}</p>
          </div>
          <button type="button" className="shell-page-header__command" onClick={() => setCommandOpen(true)}>
            <Command aria-hidden="true" />Commands
          </button>
        </header>
        <div className="shell-page-content">{children}</div>
      </main>

      <Modal isOpen={commandOpen} onClose={closeCommand} title="Search the platform" className="command-palette" initialFocusRef={commandInputRef}>
        <label className="command-palette__search">
          <Search aria-hidden="true" />
          <span className="sr-only">Search routes</span>
          <input ref={commandInputRef} value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search pages and platform areas" />
        </label>
        <div className="command-palette__results" role="listbox" aria-label="Platform destinations">
          {filteredRoutes.map(({ path, title, description, icon: Icon }) => (
            <button key={path} type="button" role="option" aria-selected={location.pathname === path} onClick={() => selectCommand(path)}>
              <Icon aria-hidden="true" />
              <span><strong>{title}</strong><small>{description}</small></span>
              {location.pathname === path && <Check aria-hidden="true" />}
            </button>
          ))}
          {filteredRoutes.length === 0 && <p>No destinations match “{query}”.</p>}
        </div>
      </Modal>
    </div>
  );
}

// Notifications are only raised by signed-in views, so their provider loads
// with the shell instead of with the sign-in page.
export default function AppShell(props) {
  return <ToastProvider><Shell {...props} /></ToastProvider>;
}
