/**
 * WWAW MVP Profile 0.3 Pre-Execution Validator.
 * Rejects malformed manifests, unresolved includes/env substitutions,
 * duplicate/dangling agent references, invalid front_man, and unsupported
 * executable definitions BEFORE any LLM call is issued.
 */

const ENV_SUBST_RE = /\$\{[^}]+\}/;
const UNSUPPORTED_EXEC_KEYS = ['python_code', 'shell_command', 'eval', 'exec_script', 'server_handler'];

export class WwawValidationError extends Error {
  constructor(issues) {
    super(`WWAW pre-execution validation failed: ${issues.join('; ')}`);
    this.name = 'WwawValidationError';
    this.issues = issues;
  }
}

function scanForDisallowedTokens(value, path, issues) {
  if (typeof value === 'string') {
    if (ENV_SUBST_RE.test(value)) {
      issues.push(`${path}: unresolved environment substitution is forbidden in published static networks`);
    }
    if (/^\s*include\s+["']/.test(value)) {
      issues.push(`${path}: unresolved HOCON include directive is forbidden`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => scanForDisallowedTokens(item, `${path}[${idx}]`, issues));
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (UNSUPPORTED_EXEC_KEYS.includes(k)) {
        issues.push(`${path}.${k}: executable server-side code definition is forbidden in browser WWAW networks`);
      }
      if (k === 'include' || k === '$include') {
        issues.push(`${path}.${k}: unresolved include key is forbidden`);
      }
      scanForDisallowedTokens(v, `${path}.${k}`, issues);
    }
  }
}

export function validateAgentManifest(manifest) {
  const issues = [];
  if (!manifest || typeof manifest !== 'object') {
    throw new WwawValidationError(['manifest must be a JSON object']);
  }
  if (manifest.wwaw_profile !== '0.3') {
    issues.push(`wwaw_profile must be "0.3" (got ${JSON.stringify(manifest.wwaw_profile)})`);
  }
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    issues.push('manifest.networks must be a non-empty array');
  } else {
    const seen = new Set();
    for (const net of manifest.networks) {
      if (!net?.name || typeof net.name !== 'string') {
        issues.push('every network entry must declare a string name');
        continue;
      }
      if (seen.has(net.name)) {
        issues.push(`duplicate network name in manifest: ${net.name}`);
      }
      seen.add(net.name);
      if (!net.front_man || typeof net.front_man !== 'string') {
        issues.push(`network "${net.name}" missing front_man`);
      }
      if (!net.hocon || typeof net.hocon !== 'string') {
        issues.push(`network "${net.name}" missing static hocon/json artifact path`);
      }
    }
  }
  if (issues.length > 0) {
    throw new WwawValidationError(issues);
  }
  return { valid: true, issues: [] };
}

export function validateNetworkDefinition(network) {
  const issues = [];
  if (!network || typeof network !== 'object') {
    throw new WwawValidationError(['network definition must be a JSON object']);
  }
  scanForDisallowedTokens(network, 'network', issues);

  if (!network.name || typeof network.name !== 'string') {
    issues.push('network.name must be a non-empty string');
  }
  if (!Array.isArray(network.tools) || network.tools.length === 0) {
    issues.push('network.tools (agent list) must be a non-empty array');
  }

  const agentNames = new Set();
  if (Array.isArray(network.tools)) {
    for (const agent of network.tools) {
      if (!agent?.name || typeof agent.name !== 'string') {
        issues.push('every agent in network.tools must have a string name');
        continue;
      }
      if (agentNames.has(agent.name)) {
        issues.push(`duplicate agent name "${agent.name}"`);
      }
      agentNames.add(agent.name);
      if (!agent.instructions || typeof agent.instructions !== 'string') {
        issues.push(`agent "${agent.name}" missing instructions`);
      }
    }
  }

  const frontMan = network.front_man || (Array.isArray(network.tools) && network.tools[0]?.name);
  if (!frontMan || !agentNames.has(frontMan)) {
    issues.push(`front_man "${frontMan || ''}" does not reference a defined agent`);
  }

  // Validate internal tool/subagent references (external peer refs use "peer://..." or "https://...")
  if (Array.isArray(network.tools)) {
    for (const agent of network.tools) {
      for (const ref of agent.tools || []) {
        if (typeof ref !== 'string') {
          issues.push(`agent "${agent.name}" has non-string tool reference`);
          continue;
        }
        const isExternal = ref.startsWith('peer:') || ref.startsWith('action:') || ref.startsWith('mcp:');
        if (!isExternal && !agentNames.has(ref)) {
          issues.push(`agent "${agent.name}" references undefined local agent "${ref}"`);
        }
      }
    }
  }

  if (issues.length > 0) {
    throw new WwawValidationError(issues);
  }
  return { valid: true, frontMan, agentCount: agentNames.size, issues: [] };
}
