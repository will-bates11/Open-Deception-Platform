import React, { useCallback, useEffect, useState } from 'react';
import { KeyRound, UserMinus, UserPlus } from 'lucide-react';

import useSystemStatus from '../../hooks/useSystemStatus';
import { apiFetch, getApiErrorMessage } from '../../utils/api';
import { getCollectionState } from '../../utils/dataState';
import { formatDateTime } from '../../utils/formatters';
import { MIN_PASSWORD_LENGTH, MISMATCH, passwordProblem } from '../../utils/passwords';
import Banner from '../ui/Banner';
import Button from '../ui/Button';
import DataState from '../ui/DataState';
import { Field, Input, Select } from '../ui/FormControls';
import Modal from '../ui/Modal';

const USERNAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ROLE_LABELS = { admin: 'Administrator', viewer: 'Viewer' };

const usernameProblem = (username) => {
  if (!username) return 'Enter a username.';
  if (!USERNAME_PATTERN.test(username)) return 'Use letters, digits, dots, hyphens, and underscores, starting with a letter or digit.';
  return '';
};

function PasswordFields({ password, confirmation, onPassword, onConfirmation, problem, show }) {
  return (
    <>
      <Field label="Password" required hint={`At least ${MIN_PASSWORD_LENGTH} characters.`} error={show && problem && problem !== MISMATCH ? problem : ''}>
        <Input type="password" autoComplete="new-password" value={password} onChange={(event) => onPassword(event.target.value)} />
      </Field>
      <Field label="Confirm password" required error={show && problem === MISMATCH ? problem : ''}>
        <Input type="password" autoComplete="new-password" value={confirmation} onChange={(event) => onConfirmation(event.target.value)} />
      </Field>
    </>
  );
}

function AddUser({ onCreated }) {
  const [username, setUsername] = useState('');
  const [role, setRole] = useState('viewer');
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState('');

  const nameProblem = usernameProblem(username);
  const problem = passwordProblem(password, confirmation, { username });

  const submit = async (event) => {
    event.preventDefault();
    setSubmitted(true);
    setFailure('');
    if (nameProblem || problem) return;
    setSaving(true);
    try {
      await apiFetch('/users', { method: 'POST', body: JSON.stringify({ username, password, role }) });
      onCreated(`Account ${username} was created.`);
      setUsername('');
      setRole('viewer');
      setSubmitted(false);
    } catch (requestError) {
      setFailure(getApiErrorMessage(requestError));
    } finally {
      // The password never stays in the form, whether or not it was accepted.
      setPassword('');
      setConfirmation('');
      setSaving(false);
    }
  };

  return (
    <form className="admin-form" onSubmit={submit} noValidate aria-labelledby="add-user-title">
      <h3 id="add-user-title">Add an account</h3>
      {failure && <Banner variant="danger" title="The account was not created">{failure}</Banner>}
      <Field label="Username" required error={submitted ? nameProblem : ''}>
        <Input autoComplete="off" value={username} onChange={(event) => setUsername(event.target.value.trim())} maxLength={64} />
      </Field>
      <Field label="Role" hint="Viewers can read assets, alerts, and analytics. Administrators can also deploy, configure, and manage accounts.">
        <Select value={role} onChange={(event) => setRole(event.target.value)}>
          <option value="viewer">Viewer</option>
          <option value="admin">Administrator</option>
        </Select>
      </Field>
      <PasswordFields password={password} confirmation={confirmation} onPassword={setPassword} onConfirmation={setConfirmation} problem={problem} show={submitted} />
      <div className="admin-form__actions">
        <Button type="submit" loading={saving} leadingIcon={<UserPlus />}>Create account</Button>
      </div>
    </form>
  );
}

function ResetPassword({ account, onClose, onDone }) {
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState('');
  const problem = passwordProblem(password, confirmation, { username: account.username });

  const submit = async (event) => {
    event.preventDefault();
    setSubmitted(true);
    setFailure('');
    if (problem) return;
    setSaving(true);
    try {
      await apiFetch(`/users/${encodeURIComponent(account.username)}/password`, { method: 'PUT', body: JSON.stringify({ password }) });
      onDone(`The password of ${account.username} was changed and its sessions were ended.`);
    } catch (requestError) {
      setFailure(getApiErrorMessage(requestError));
      setPassword('');
      setConfirmation('');
      setSubmitted(false);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal isOpen onClose={onClose} title={`Set a new password for ${account.username}`}>
      <form className="admin-form" onSubmit={submit} noValidate>
        <p className="admin-note">The account is signed out everywhere. Give the new password to its owner through a channel you trust.</p>
        {failure && <Banner variant="danger" title="The password was not changed">{failure}</Banner>}
        <PasswordFields password={password} confirmation={confirmation} onPassword={setPassword} onConfirmation={setConfirmation} problem={problem} show={submitted} />
        <div className="admin-form__actions">
          <Button variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={saving}>Set password</Button>
        </div>
      </form>
    </Modal>
  );
}

export default function UsersSection({ currentUsername }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [resetFor, setResetFor] = useState(null);
  const [deactivating, setDeactivating] = useState(null);
  const [busy, setBusy] = useState('');

  const load = useCallback(async () => {
    try {
      const result = await apiFetch('/users');
      setUsers(Array.isArray(result.data?.users) ? result.data.users : []);
      setError(null);
    } catch (requestError) {
      setError(requestError);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const succeeded = (message) => {
    setNotice({ variant: 'success', message });
    load();
  };

  const setActive = async (account, active) => {
    setBusy(account.username);
    setDeactivating(null);
    try {
      await apiFetch(`/users/${encodeURIComponent(account.username)}/${active ? 'activate' : 'deactivate'}`, { method: 'POST' });
      succeeded(active ? `Account ${account.username} was activated.` : `Account ${account.username} was deactivated and its sessions were ended.`);
    } catch (requestError) {
      // Nothing changed on the server; the list still shows the real state.
      setNotice({ variant: 'danger', message: getApiErrorMessage(requestError) });
    } finally {
      setBusy('');
    }
  };

  // Read-only: the session rules are part of the deployment configuration.
  const { status: platform } = useSystemStatus(5 * 60 * 1000);
  const policy = platform?.session_policy;
  const dataState = getCollectionState({ loading, error, hasData: users.length > 0 });
  const canRender = ['ready', 'partial'].includes(dataState.kind);

  return (
    <div className="admin-section">
      <header className="admin-section__header">
        <div>
          <h2>Accounts</h2>
          <p>Who can sign in, and with which role. Changes take effect immediately.</p>
        </div>
      </header>
      {notice && <Banner variant={notice.variant} onDismiss={() => setNotice(null)}>{notice.message}</Banner>}

      <div className="admin-grid">
        <section className="admin-card admin-card--wide" aria-labelledby="accounts-title">
          <h3 id="accounts-title">Accounts ({canRender ? users.length : 'unavailable'})</h3>
          {dataState.kind === 'partial' && <DataState state={dataState} onRetry={load} compact />}
          {!canRender ? (
            <DataState state={dataState} onRetry={load} compact />
          ) : (
            <div className="admin-table-wrap" role="region" aria-label="Accounts table" tabIndex="0">
              <table className="admin-table">
                <thead><tr><th scope="col">Username</th><th scope="col">Role</th><th scope="col">State</th><th scope="col">Created</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
                <tbody>
                  {users.map((account) => {
                    const isSelf = account.username === currentUsername;
                    return (
                      <tr key={account.username}>
                        <th scope="row">{account.username}{isSelf && <span className="admin-you"> (you)</span>}</th>
                        <td>{ROLE_LABELS[account.role] || account.role}</td>
                        <td>{account.is_active ? 'Active' : 'Deactivated'}</td>
                        <td>{formatDateTime(account.created_at)}</td>
                        <td className="admin-table__actions">
                          <Button variant="ghost" size="sm" leadingIcon={<KeyRound />} onClick={() => setResetFor(account)} aria-label={`Set a new password for ${account.username}`}>Set password</Button>
                          {account.is_active ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              leadingIcon={<UserMinus />}
                              disabled={isSelf || busy === account.username}
                              title={isSelf ? 'You cannot deactivate your own account.' : undefined}
                              onClick={() => setDeactivating(account)}
                              aria-label={`Deactivate ${account.username}`}
                            >
                              Deactivate
                            </Button>
                          ) : (
                            <Button variant="ghost" size="sm" disabled={busy === account.username} onClick={() => setActive(account, true)} aria-label={`Activate ${account.username}`}>Activate</Button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="admin-card" aria-label="Add an account">
          <AddUser onCreated={succeeded} />
        </section>

        {policy && (
          <section className="admin-card" aria-labelledby="session-policy-title">
            <h3 id="session-policy-title">Session policy</h3>
            <dl className="admin-facts">
              <div><dt>Session length</dt><dd>{policy.access_token_minutes} minutes</dd></div>
              <div><dt>Cookie sent over</dt><dd>{policy.cookie_secure ? 'HTTPS only' : 'HTTP and HTTPS'}</dd></div>
              <div><dt>Cross-site requests</dt><dd className="admin-capitalize">SameSite {policy.cookie_same_site}</dd></div>
            </dl>
            <p className="admin-note">These rules apply to every account and are set when the platform is deployed (<code>ACCESS_TOKEN_EXPIRE_MINUTES</code>, <code>AUTH_COOKIE_SAMESITE</code>). Changing a password or deactivating an account ends its sessions at once.</p>
          </section>
        )}
      </div>

      {resetFor && (
        <ResetPassword
          account={resetFor}
          onClose={() => setResetFor(null)}
          onDone={(message) => { setResetFor(null); succeeded(message); }}
        />
      )}
      {deactivating && (
        <Modal isOpen onClose={() => setDeactivating(null)} title={`Deactivate ${deactivating.username}?`}>
          <p>The account can no longer sign in, and its current sessions end now. You can activate it again later.</p>
          <div className="admin-form__actions">
            <Button variant="secondary" onClick={() => setDeactivating(null)}>Cancel</Button>
            <Button variant="danger" onClick={() => setActive(deactivating, false)}>Deactivate account</Button>
          </div>
        </Modal>
      )}
    </div>
  );
}
