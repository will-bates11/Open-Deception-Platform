// Client-side checks that mirror the password rules of the API, so that a
// problem is explained before the request is sent. The API remains the
// authority and its answer is shown when it disagrees.
export const MIN_PASSWORD_LENGTH = 12;
export const MISMATCH = 'The two entries do not match.';

/** Explain what is wrong with a new password, or return an empty string. */
export const passwordProblem = (password, confirmation, { current, username } = {}) => {
  if (password.length < MIN_PASSWORD_LENGTH) return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
  if (username && password.toLowerCase() === username.toLowerCase()) return 'The password cannot be the username.';
  if (current !== undefined && password === current) return 'Choose a password that differs from the current one.';
  if (password !== confirmation) return MISMATCH;
  return '';
};
