/**
 * WWAW MVP Profile 0.3 Section 3.2 Cross-Origin Peer Loader.
 * 1. Enforces per-hop user consent identifying peer origin & purpose.
 * 2. Fetches peer `agent-manifest.json` with ZERO caller LLM credentials.
 * 3. Exact-match network lookup (fail closed on miss).
 * 4. Fetches static HOCON/JSON network definition and runs pre-execution validation.
 */

import { validateAgentManifest, validateNetworkDefinition } from './validator.js';

export class PeerConsentDeniedError extends Error {
  constructor(origin, purpose) {
    super(`User denied consent to contact peer origin ${origin} (${purpose})`);
    this.name = 'PeerConsentDeniedError';
    this.origin = origin;
  }
}

export class PeerNetworkNotFoundError extends Error {
  constructor(origin, networkName) {
    super(`Peer origin ${origin} does not publish exact network "${networkName}"`);
    this.name = 'PeerNetworkNotFoundError';
  }
}

export class PeerLoader {
  constructor({ fetchImpl = globalThis.fetch, requestConsent, budget = null } = {}) {
    this.fetchImpl = fetchImpl;
    this.requestConsent = requestConsent;
    this.budget = budget;
    this.consentedOrigins = new Set();
  }

  async ensureConsent(origin, purpose) {
    if (this.consentedOrigins.has(origin)) {
      return true;
    }
    if (typeof this.requestConsent !== 'function') {
      throw new PeerConsentDeniedError(origin, 'no consent handler configured (fail closed)');
    }
    const granted = await this.requestConsent({ origin, purpose });
    if (!granted) {
      throw new PeerConsentDeniedError(origin, purpose);
    }
    this.consentedOrigins.add(origin);
    return true;
  }

  async loadPeerNetwork({ peerBaseUrl, networkName, purpose = 'cross-origin peer delegation' }) {
    const parsed = new URL(peerBaseUrl);
    const origin = parsed.origin;
    await this.ensureConsent(origin, purpose);

    if (this.budget) {
      this.budget.recordRemoteCall();
    }

    const baseClean = peerBaseUrl.replace(/\/+$/, '');
    const manifestUrl = `${baseClean}/agent-manifest.json`;
    // NEVER send Authorization or visitor router headers to peer origins.
    const manifestResp = await this.fetchImpl(manifestUrl, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      headers: { Accept: 'application/json' },
    });
    if (!manifestResp.ok) {
      throw new Error(`Failed to fetch peer manifest at ${manifestUrl}: HTTP ${manifestResp.status}`);
    }
    const manifest = await manifestResp.json();
    validateAgentManifest(manifest);

    // Exact-match lookup (fail closed on miss)
    const entry = manifest.networks.find((n) => n.name === networkName);
    if (!entry) {
      throw new PeerNetworkNotFoundError(origin, networkName);
    }

    if (this.budget) {
      this.budget.recordRemoteCall();
    }

    const networkUrl = new URL(entry.hocon, `${baseClean}/`).toString();
    const netResp = await this.fetchImpl(networkUrl, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      headers: { Accept: 'application/json' },
    });
    if (!netResp.ok) {
      throw new Error(`Failed to fetch peer network at ${networkUrl}: HTTP ${netResp.status}`);
    }
    const network = await netResp.json();
    validateNetworkDefinition(network);

    return {
      origin,
      manifest,
      network,
      frontMan: entry.front_man || network.front_man,
    };
  }
}
