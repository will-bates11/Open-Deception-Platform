// Personal display preferences, stored in this browser only.
import { useEffect, useState } from 'react';

export const PREFERENCES = {
  density: { key: 'odp-density', values: ['comfortable', 'compact'], fallback: 'comfortable' },
  timezone: { key: 'odp-timezone', values: ['local', 'utc'], fallback: 'local' },
};
const CHANGE_EVENT = 'odp:preference';

export const getPreference = (name) => {
  const definition = PREFERENCES[name];
  try {
    const stored = localStorage.getItem(definition.key);
    return definition.values.includes(stored) ? stored : definition.fallback;
  } catch {
    // Storage can be unavailable, for example in a locked-down browser profile.
    return definition.fallback;
  }
};

/** Apply the preferences that change the document itself. */
export const applyDisplayPreferences = () => {
  document.documentElement.dataset.density = getPreference('density');
};

/**
 * Store a preference and notify every view in this tab. A value outside the
 * allowed set is rejected and the stored preference is left as it was.
 */
export const setPreference = (name, value) => {
  const definition = PREFERENCES[name];
  if (!definition || !definition.values.includes(value)) {
    throw new Error(`${value} is not a valid ${name} preference`);
  }
  localStorage.setItem(definition.key, value);
  applyDisplayPreferences();
  window.dispatchEvent(new Event(CHANGE_EVENT));
  return value;
};

export const resetPreferences = () => {
  Object.values(PREFERENCES).forEach((definition) => localStorage.removeItem(definition.key));
  applyDisplayPreferences();
  window.dispatchEvent(new Event(CHANGE_EVENT));
};

export const usePreference = (name) => {
  const [value, setValue] = useState(() => getPreference(name));
  useEffect(() => {
    const update = () => setValue(getPreference(name));
    window.addEventListener(CHANGE_EVENT, update);
    window.addEventListener('storage', update);
    return () => {
      window.removeEventListener(CHANGE_EVENT, update);
      window.removeEventListener('storage', update);
    };
  }, [name]);
  return value;
};
