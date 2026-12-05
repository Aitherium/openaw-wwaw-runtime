/**
 * Deny-by-default sly_data private context isolation (WWAW MVP Profile 0.3).
 * Undeclared keys and credential-like fields are NEVER forwarded downstream
 * to peer agents or merged back upstream without explicit field allow rules.
 */

const FORBIDDEN_CREDENTIAL_KEYS = new Set([
  'api_key',
  'apikey',
  'authorization',
  'bearer',
  'token',
  'secret',
  'password',
  'router_api_key',
]);

function isForbiddenKey(key) {
  const norm = String(key || '').toLowerCase();
  return FORBIDDEN_CREDENTIAL_KEYS.has(norm) || norm.endsWith('_api_key') || norm.endsWith('_secret');
}

export function filterSlyDataDownstream(slyData, allowDownstream = []) {
  if (!slyData || typeof slyData !== 'object' || !Array.isArray(allowDownstream) || allowDownstream.length === 0) {
    return {};
  }
  const allowed = new Set(allowDownstream);
  const out = {};
  for (const [k, v] of Object.entries(slyData)) {
    if (allowed.has(k) && !isForbiddenKey(k)) {
      out[k] = structuredClone(v);
    }
  }
  return out;
}

export function mergeSlyDataUpstream(baseSlyData, returnedSlyData, allowUpstream = []) {
  const next = baseSlyData && typeof baseSlyData === 'object' ? structuredClone(baseSlyData) : {};
  if (!returnedSlyData || typeof returnedSlyData !== 'object' || !Array.isArray(allowUpstream) || allowUpstream.length === 0) {
    return next;
  }
  const allowed = new Set(allowUpstream);
  for (const [k, v] of Object.entries(returnedSlyData)) {
    if (allowed.has(k) && !isForbiddenKey(k)) {
      next[k] = structuredClone(v);
    }
  }
  return next;
}
