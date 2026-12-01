/**
 * Finish a response whose body the caller does not need.
 *
 * The browser keeps a fetch open until its body has been read, so a response
 * that is only inspected for its status holds its connection until garbage
 * collection. The body is read rather than cancelled because a cancelled
 * request is reported as a failed one.
 */
export const discardBody = (response) => {
  if (typeof response?.arrayBuffer !== 'function' || response.bodyUsed) return;
  response.arrayBuffer().catch(() => {});
};
