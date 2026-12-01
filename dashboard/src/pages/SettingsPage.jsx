import React, { useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';

import HealthSection from '../components/admin/HealthSection';
import IntegrationsSection from '../components/admin/IntegrationsSection';
import PreferencesSection from '../components/admin/PreferencesSection';
import UsersSection from '../components/admin/UsersSection';
import Tabs from '../components/ui/Tabs';
import './SettingsPage.css';

/**
 * Administration workspace. Personal preferences are kept apart from the
 * platform sections, and a section that the signed-in role may not use is
 * not offered at all.
 */
const SettingsPage = ({ role = 'viewer', username = '' }) => {
  const [searchParams, setSearchParams] = useSearchParams();

  useEffect(() => {
    document.title = 'Settings | Open Deception Platform';
  }, []);

  const tabs = [
    { id: 'preferences', label: 'Preferences', content: <PreferencesSection username={username} /> },
    { id: 'health', label: 'Platform health', content: <HealthSection role={role} /> },
    { id: 'integrations', label: 'Integrations', content: <IntegrationsSection role={role} /> },
  ];
  if (role === 'admin') {
    tabs.push({ id: 'accounts', label: 'Accounts', content: <UsersSection currentUsername={username} /> });
  }
  const requested = searchParams.get('section');
  const activeId = tabs.some((tab) => tab.id === requested) ? requested : 'preferences';

  return (
    <div className="page-container">
      <div className="admin-workspace">
        <Tabs
          label="Settings sections"
          tabs={tabs}
          activeId={activeId}
          onChange={(id) => setSearchParams(id === 'preferences' ? {} : { section: id }, { replace: true })}
        />
      </div>
    </div>
  );
};

export default SettingsPage;
