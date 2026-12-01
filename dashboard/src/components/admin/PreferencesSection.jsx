import React, { useState } from 'react';

import { useTheme } from '../../ThemeContext';
import { apiFetch, getApiErrorMessage } from '../../utils/api';
import { setAuthMessage } from '../../utils/auth';
import { MIN_PASSWORD_LENGTH, MISMATCH, passwordProblem } from '../../utils/passwords';
import { PREFERENCES, resetPreferences, setPreference, usePreference } from '../../utils/preferences';
import {
  DEFAULT_REFRESH_SECONDS, REFRESH_OPTIONS_SECONDS, setRefreshSeconds, useRefreshSeconds,
} from '../../utils/refreshPreference';
import Banner from '../ui/Banner';
import Button from '../ui/Button';
import { Field, Input, Select, Switch } from '../ui/FormControls';

function ChangePassword({ username }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState('');

  const problem = passwordProblem(next, confirmation, { current, username });
  const currentMissing = current.length === 0;

  const submit = async (event) => {
    event.preventDefault();
    setSubmitted(true);
    setFailure('');
    if (problem || currentMissing) return;
    setSaving(true);
    try {
      await apiFetch('/auth/password', {
        method: 'POST',
        body: JSON.stringify({ current_password: current, new_password: next }),
      });
      // Changing the password ends every session of the account, this one included.
      setAuthMessage('Your password was changed. Sign in with the new password.');
      window.location.assign('/login');
    } catch (requestError) {
      setFailure(requestError?.status === 403 ? 'The current password is not correct.' : getApiErrorMessage(requestError));
      // Nothing was changed. The entries are cleared so they do not linger on screen.
      setCurrent('');
      setNext('');
      setConfirmation('');
      setSubmitted(false);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form className="admin-form" onSubmit={submit} noValidate aria-labelledby="change-password-title">
      <h3 id="change-password-title">Change password</h3>
      <p className="admin-note">Signed in as <strong>{username}</strong>. Changing the password signs this account out everywhere.</p>
      {failure && <Banner variant="danger" title="The password was not changed">{failure}</Banner>}
      <Field label="Current password" required error={submitted && currentMissing ? 'Enter the current password.' : ''}>
        <Input type="password" autoComplete="current-password" value={current} onChange={(event) => setCurrent(event.target.value)} />
      </Field>
      <Field label="New password" required hint={`At least ${MIN_PASSWORD_LENGTH} characters.`} error={submitted && problem && problem !== MISMATCH ? problem : ''}>
        <Input type="password" autoComplete="new-password" value={next} onChange={(event) => setNext(event.target.value)} />
      </Field>
      <Field label="Confirm new password" required error={submitted && problem === MISMATCH ? problem : ''}>
        <Input type="password" autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} />
      </Field>
      <div className="admin-form__actions">
        <Button type="submit" loading={saving}>Change password</Button>
      </div>
    </form>
  );
}

export default function PreferencesSection({ username }) {
  const { theme, setTheme } = useTheme();
  const density = usePreference('density');
  const timezone = usePreference('timezone');
  const refreshSeconds = useRefreshSeconds();
  const [saved, setSaved] = useState('');

  // Each control saves on change. A value the store rejects leaves the
  // previous preference in place and is reported.
  const save = (label, apply) => {
    try {
      apply();
      setSaved(`${label} saved.`);
    } catch {
      setSaved(`${label} could not be saved. The previous value is still in effect.`);
    }
  };

  const reset = () => {
    resetPreferences();
    setTheme('light');
    setRefreshSeconds(DEFAULT_REFRESH_SECONDS);
    setSaved('Preferences reset to their defaults.');
  };

  return (
    <div className="admin-section">
      <header className="admin-section__header">
        <div>
          <h2>Personal preferences</h2>
          <p>These settings are stored in this browser and affect only what you see. They do not change the platform.</p>
        </div>
        <Button variant="secondary" size="sm" onClick={reset}>Reset to defaults</Button>
      </header>
      <p className="admin-saved" role="status" aria-live="polite" data-testid="preferences-saved">{saved}</p>

      <div className="admin-grid">
        <section className="admin-card" aria-labelledby="appearance-title">
          <h3 id="appearance-title">Appearance</h3>
          <Switch
            label="Dark mode"
            description="Use the dark color theme."
            checked={theme === 'dark'}
            onChange={(event) => save('Theme', () => setTheme(event.target.checked ? 'dark' : 'light'))}
          />
          <Field label="Density" hint="Compact fits more rows on screen. Text and control sizes stay the same.">
            <Select value={density} onChange={(event) => save('Density', () => setPreference('density', event.target.value))}>
              {PREFERENCES.density.values.map((value) => <option key={value} value={value}>{value === 'compact' ? 'Compact' : 'Comfortable'}</option>)}
            </Select>
          </Field>
        </section>

        <section className="admin-card" aria-labelledby="time-title">
          <h3 id="time-title">Time and refresh</h3>
          <Field label="Time zone" hint="How timestamps are shown throughout the dashboard.">
            <Select value={timezone} onChange={(event) => save('Time zone', () => setPreference('timezone', event.target.value))}>
              <option value="local">Browser time zone</option>
              <option value="utc">UTC</option>
            </Select>
          </Field>
          <Field label="Refresh interval" hint="How often views reload their data. The alert queue uses the live stream when it is connected.">
            <Select value={String(refreshSeconds)} onChange={(event) => save('Refresh interval', () => setRefreshSeconds(event.target.value))}>
              {REFRESH_OPTIONS_SECONDS.map((seconds) => <option key={seconds} value={seconds}>{seconds} seconds</option>)}
            </Select>
          </Field>
        </section>

        <section className="admin-card" aria-label="Account">
          <ChangePassword username={username} />
        </section>
      </div>
    </div>
  );
}
