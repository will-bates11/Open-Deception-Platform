import React, { useEffect, useState } from 'react';
import { Activity, ArrowRight, CircleCheck, Info, ShieldCheck } from 'lucide-react';

import Badge from '../components/ui/Badge';
import Banner from '../components/ui/Banner';
import Button from '../components/ui/Button';
import Card from '../components/ui/Card';
import DataTable from '../components/ui/DataTable';
import Drawer from '../components/ui/Drawer';
import EmptyState from '../components/ui/EmptyState';
import { Field, Input, Select, Switch, Textarea } from '../components/ui/FormControls';
import Modal from '../components/ui/Modal';
import { SkeletonCard } from '../components/ui/SkeletonLoader';
import StatusIndicator from '../components/ui/StatusIndicator';
import Tabs from '../components/ui/Tabs';
import Tooltip from '../components/ui/Tooltip';
import { useToast } from '../components/ui/Toast';
import { useTheme } from '../ThemeContext';
import './DesignSystemPage.css';

const SWATCHES = [
  ['Primary', 'var(--color-primary)'],
  ['Success', 'var(--color-success)'],
  ['Warning', 'var(--color-warning)'],
  ['Danger', 'var(--color-danger)'],
  ['Info', 'var(--color-info)'],
  ['Surface', 'var(--color-surface)'],
];

const tableColumns = [
  { key: 'asset', label: 'Asset' },
  { key: 'protocol', label: 'Protocol' },
  { key: 'status', label: 'Status', render: (row) => <StatusIndicator status={row.status} label={row.status === 'online' ? 'Online' : 'Warning'} /> },
];

const tableRows = [
  { asset: 'edge-http-01', protocol: 'HTTP', status: 'online' },
  { asset: 'admin-ssh-02', protocol: 'SSH', status: 'warning' },
];

export default function DesignSystemPage() {
  const { theme, toggleTheme } = useTheme();
  const toast = useToast();
  const [enabled, setEnabled] = useState(true);
  const [activeTab, setActiveTab] = useState('overview');
  const [modalOpen, setModalOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  useEffect(() => {
    document.title = 'Design System | Open Deception Platform';
  }, []);

  const tabs = [
    { id: 'overview', label: 'Overview', content: 'Prioritize clear hierarchy, operational context, and predictable interaction states.' },
    { id: 'usage', label: 'Usage', content: 'Use semantic tokens and shared components instead of route-specific colors or controls.' },
    { id: 'accessibility', label: 'Accessibility', content: 'Pair status color with text and icons, preserve focus, and honor reduced motion.' },
  ];

  return (
    <div className="design-system-page">
      <header className="design-system-hero">
        <div>
          <span className="design-system-eyebrow">Open Deception Platform</span>
          <h1>Design System</h1>
          <p>A high-signal visual and interaction foundation for trustworthy security operations.</p>
        </div>
        <Button variant="secondary" onClick={toggleTheme}>
          Use {theme === 'dark' ? 'light' : 'dark'} theme
        </Button>
      </header>

      <Banner variant="info" title="Living reference">
        This route documents approved primitives and critical states. Product routes should consume these components and tokens.
      </Banner>

      <section className="design-system-section" aria-labelledby="foundations-title">
        <div className="design-system-section__heading">
          <span>01</span>
          <div><h2 id="foundations-title">Foundations</h2><p>Semantic color, typography, spacing, elevation, and density.</p></div>
        </div>
        <div className="swatch-grid">
          {SWATCHES.map(([name, color]) => (
            <div className="swatch" key={name}>
              <span className="swatch__color" style={{ background: color }} />
              <span>{name}</span>
            </div>
          ))}
        </div>
        <div className="type-samples">
          <p className="type-sample type-sample--display">Situational awareness</p>
          <p className="type-sample type-sample--heading">Investigate activity with confidence</p>
          <p className="type-sample">Body text stays readable at dense operational layouts and supported viewport sizes.</p>
          <code>event.source_ip = 203.0.113.10</code>
        </div>
      </section>

      <section className="design-system-section" aria-labelledby="actions-title">
        <div className="design-system-section__heading">
          <span>02</span>
          <div><h2 id="actions-title">Actions and status</h2><p>Every state uses language or iconography in addition to color.</p></div>
        </div>
        <Card title="Controls" description="Approved hierarchy, size, and feedback states">
          <div className="component-row">
            <Button leadingIcon={<ShieldCheck aria-hidden="true" />}>Deploy asset</Button>
            <Button variant="secondary">Review details</Button>
            <Button variant="danger">Remove</Button>
            <Button variant="ghost">Cancel</Button>
            <Button loading>Deploying</Button>
            <Button disabled>Unavailable</Button>
          </div>
          <div className="component-row">
            <Badge variant="success" icon={<CircleCheck />}>Healthy</Badge>
            <Badge variant="warning">Degraded</Badge>
            <Badge variant="danger">Critical</Badge>
            <Badge variant="info">Streaming</Badge>
            <Badge variant="neutral">Unknown</Badge>
          </div>
          <div className="component-row">
            <StatusIndicator status="online" label="Online" />
            <StatusIndicator status="warning" label="Degraded" />
            <StatusIndicator status="error" label="Failed" />
            <StatusIndicator status="offline" label="Offline" />
          </div>
        </Card>
      </section>

      <section className="design-system-section" aria-labelledby="forms-title">
        <div className="design-system-section__heading">
          <span>03</span>
          <div><h2 id="forms-title">Forms and selection</h2><p>Persistent labels, actionable errors, and generous target sizes.</p></div>
        </div>
        <Card>
          <div className="form-grid">
            <Field label="Asset name" hint="Use a name operators can recognize."><Input defaultValue="edge-http-01" /></Field>
            <Field label="Protocol" required><Select defaultValue="ssh"><option value="http">HTTP</option><option value="ssh">SSH</option><option value="ftp">FTP</option></Select></Field>
            <Field label="Listener port" error="Port 22 is already allocated."><Input type="number" defaultValue="22" /></Field>
            <Field label="Operator note"><Textarea placeholder="Add investigation context" /></Field>
          </div>
          <Switch checked={enabled} onChange={(event) => setEnabled(event.target.checked)} label="Stream alerts" description="Receive new activity without waiting for the next poll." />
        </Card>
      </section>

      <section className="design-system-section" aria-labelledby="data-title">
        <div className="design-system-section__heading">
          <span>04</span>
          <div><h2 id="data-title">Data and disclosure</h2><p>Dense information remains structured, navigable, and responsive.</p></div>
        </div>
        <div className="component-grid">
          <Card title="Asset health" elevated>
            <DataTable caption="Example asset health" columns={tableColumns} rows={tableRows} getRowKey={(row) => row.asset} />
          </Card>
          <Card title="Guidance">
            <Tabs tabs={tabs} activeId={activeTab} onChange={setActiveTab} label="Design guidance" />
            <Tooltip content="Exact timestamps are available on focus and hover.">
              <Button variant="ghost" leadingIcon={<Info aria-hidden="true" />}>Why this matters</Button>
            </Tooltip>
          </Card>
        </div>
      </section>

      <section className="design-system-section" aria-labelledby="feedback-title">
        <div className="design-system-section__heading">
          <span>05</span>
          <div><h2 id="feedback-title">Feedback and overlays</h2><p>Loading, empty, success, error, modal, drawer, and notification patterns.</p></div>
        </div>
        <div className="banner-stack">
          <Banner variant="success" title="Configuration saved">The asset will use the new policy on its next restart.</Banner>
          <Banner variant="warning" title="Data is stale">Live updates paused two minutes ago. Last confirmed records remain visible.</Banner>
          <Banner variant="danger" title="Deployment failed">Port allocation changed before the request completed.</Banner>
        </div>
        <div className="component-grid component-grid--feedback">
          <SkeletonCard />
          <Card><EmptyState icon={<Activity aria-hidden="true" />} title="No activity in this range" description="Try a longer time range or clear active filters." action={<Button variant="secondary">Clear filters</Button>} /></Card>
        </div>
        <div className="component-row">
          <Button onClick={() => setModalOpen(true)}>Open dialog</Button>
          <Button variant="secondary" onClick={() => setDrawerOpen(true)} trailingIcon={<ArrowRight aria-hidden="true" />}>Open drawer</Button>
          <Button variant="ghost" onClick={() => toast.success('Connection verified at 18:00 UTC')}>Show toast</Button>
        </div>
      </section>

      <Modal isOpen={modalOpen} onClose={() => setModalOpen(false)} title="Confirm deployment">
        <p>This example traps focus, closes with Escape, and restores focus to its trigger.</p>
        <Button onClick={() => setModalOpen(false)}>Confirm</Button>
      </Modal>
      <Drawer isOpen={drawerOpen} onClose={() => setDrawerOpen(false)} title="Asset details">
        <p>Drawers preserve page context while exposing supporting information.</p>
        <Button onClick={() => setDrawerOpen(false)}>Done</Button>
      </Drawer>
    </div>
  );
}
