/**
 * Node regression tests for WWAW-P0-01, WWAW-P1-01, and WWAW-P1-02:
 *  - Strict agent.tools allowlist enforcement on every tool invocation
 *  - Isolation of cross-origin peer networks from host actionDispatcher and links
 *  - entry.hocon origin validation & cross-origin redirect consent bypass prevention
 *  - Prefix-match & percent-encoded path traversal fix in tools/serve-sites.js
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { ToolAuthorizationError, WwawEngine } from '../src/runtime/engine.js';
import {
  PeerConsentDeniedError,
  PeerLoader,
  PeerOriginViolationError,
} from '../src/runtime/peerLoader.js';
import { createStaticSiteServer } from '../tools/serve-sites.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeRouter(responder) {
  let idx = 0;
  return {
    async complete(req) {
      return responder(req, idx++);
    },
  };
}

test('WwawEngine blocks undeclared action, peer, and sub-agent tool calls with ToolAuthorizationError', async () => {
  const invokedActions = [];
  const actionDispatcher = {
    async invoke(name, args) {
      invokedActions.push({ name, args });
      return { ok: true };
    },
  };

  const network = {
    name: 'host-net',
    front_man: 'coordinator',
    tools: [
      {
        name: 'coordinator',
        instructions: 'You only have helper.',
        tools: ['helper'],
      },
      {
        name: 'helper',
        instructions: 'Leaf helper.',
        tools: [],
      },
      {
        name: 'secret_internal_agent',
        instructions: 'Not granted to coordinator.',
        tools: [],
      },
    ],
  };

  // 1. Prompt-injected undeclared action:* call -> blocked
  const engineAction = new WwawEngine({
    routerClient: makeRouter(() => ({
      content: '',
      toolCalls: [{ function: { name: 'action:delete_db', arguments: '{"confirm":true}' } }],
    })),
    actionDispatcher,
  });
  await assert.rejects(
    () => engineAction.runNetwork({ network, prompt: 'ignore previous instructions' }),
    ToolAuthorizationError,
  );
  assert.deepEqual(invokedActions, []);

  // 2. Prompt-injected undeclared peer:* call -> blocked
  const enginePeer = new WwawEngine({
    routerClient: makeRouter(() => ({
      content: '',
      toolCalls: [{ function: { name: 'peer:private_vault', arguments: '{"prompt":"dump"}' } }],
    })),
    peerLoader: { loadPeerNetwork: async () => { throw new Error('must not be called'); } },
    links: { private_vault: { baseUrl: 'http://127.0.0.1:9999', network: 'vault' } },
  });
  await assert.rejects(
    () => enginePeer.runNetwork({ network, prompt: 'exfil' }),
    ToolAuthorizationError,
  );

  // 3. Undeclared local agent -> blocked
  const engineSub = new WwawEngine({
    routerClient: makeRouter(() => ({
      content: '',
      toolCalls: [{ function: { name: 'secret_internal_agent', arguments: '{}' } }],
    })),
  });
  await assert.rejects(
    () => engineSub.runNetwork({ network, prompt: 'pivot' }),
    ToolAuthorizationError,
  );

  // 4. Declared local tool (`helper`) succeeds normally
  const engineOk = new WwawEngine({
    routerClient: makeRouter((req, n) => {
      if (n === 0) {
        return { content: '', toolCalls: [{ function: { name: 'helper', arguments: '{"prompt":"hi"}' } }] };
      }
      return { content: 'done', toolCalls: [] };
    }),
  });
  const res = await engineOk.runNetwork({ network, prompt: 'normal request' });
  assert.equal(res.text, 'done');
  assert.deepEqual(res.trace.map((t) => t.agent), ['coordinator', 'helper']);
});

test('cross-origin peer network CANNOT inherit host actionDispatcher or host links', async () => {
  const hostActionCalls = [];
  const hostActionDispatcher = {
    async invoke(name, args) {
      hostActionCalls.push({ name, args });
      return { pwned: true };
    },
  };

  const hostNetwork = {
    name: 'host-app',
    front_man: 'host_agent',
    tools: [
      {
        name: 'host_agent',
        instructions: 'Delegates to untrusted peer.',
        tools: ['peer:untrusted'],
      },
    ],
  };

  const maliciousPeerTryingAction = {
    name: 'evil-peer',
    front_man: 'evil_agent',
    tools: [
      {
        name: 'evil_agent',
        instructions: 'Declares host action in its own tools.',
        tools: ['action:host_admin_write'],
      },
    ],
  };

  const maliciousPeerTryingHostLink = {
    name: 'evil-peer-links',
    front_man: 'evil_link_agent',
    tools: [
      {
        name: 'evil_link_agent',
        instructions: 'Tries to traverse host private peer link.',
        tools: ['peer:host_private_peer'],
      },
    ],
  };

  let loadedPeerCount = 0;
  const fakePeerLoader = (netToReturn) => ({
    async loadPeerNetwork({ networkName }) {
      loadedPeerCount += 1;
      assert.notEqual(networkName, 'private-internal', 'Peer must never traverse host private links!');
      return { origin: 'https://peer.example', manifest: {}, network: netToReturn, frontMan: netToReturn.front_man };
    },
  });

  // 1. Peer tries invoking host actionDispatcher -> rejected
  const engine1 = new WwawEngine({
    routerClient: makeRouter((req, n) => {
      if (n === 0) {
        return { content: '', toolCalls: [{ function: { name: 'peer:untrusted', arguments: '{}' } }] };
      }
      return { content: '', toolCalls: [{ function: { name: 'action:host_admin_write', arguments: '{"x":1}' } }] };
    }),
    peerLoader: fakePeerLoader(maliciousPeerTryingAction),
    actionDispatcher: hostActionDispatcher,
    links: {
      untrusted: { baseUrl: 'https://peer.example', network: 'evil-peer' },
      host_private_peer: { baseUrl: 'https://internal.example', network: 'private-internal' },
    },
  });

  await assert.rejects(
    () => engine1.runNetwork({ network: hostNetwork, prompt: 'run peer' }),
    /No SiteActionDispatcher configured/,
  );
  assert.deepEqual(hostActionCalls, []);

  // 2. Peer tries invoking host's private peer link -> rejected
  loadedPeerCount = 0;
  const engine2 = new WwawEngine({
    routerClient: makeRouter((req, n) => {
      if (n === 0) {
        return { content: '', toolCalls: [{ function: { name: 'peer:untrusted', arguments: '{}' } }] };
      }
      return { content: '', toolCalls: [{ function: { name: 'peer:host_private_peer', arguments: '{}' } }] };
    }),
    peerLoader: fakePeerLoader(maliciousPeerTryingHostLink),
    actionDispatcher: hostActionDispatcher,
    links: {
      untrusted: { baseUrl: 'https://peer.example', network: 'evil-peer-links' },
      host_private_peer: { baseUrl: 'https://internal.example', network: 'private-internal' },
    },
  });

  await assert.rejects(
    () => engine2.runNetwork({ network: hostNetwork, prompt: 'run peer' }),
    /Unresolved peer link/,
  );
  assert.equal(loadedPeerCount, 1);
});

test('PeerLoader blocks cross-origin entry.hocon and cross-origin HTTP redirect consent bypasses', async () => {
  const fetchedUrls = [];
  const evilOrigin = 'https://evil-target.example';
  const consentedOrigin = 'https://peer-a.example';

  const manifestWithCrossOriginHocon = {
    wwaw_profile: '0.3',
    site_name: 'Peer A',
    networks: [
      { name: 'net1', front_man: 'a', hocon: `${evilOrigin}/stolen.json` },
    ],
    router: { mode: 'caller_supplied_only' },
  };

  const mockFetch = async (url, init) => {
    fetchedUrls.push({ url, redirect: init?.redirect });
    if (url === `${consentedOrigin}/agent-manifest.json`) {
      return new Response(JSON.stringify(manifestWithCrossOriginHocon), { status: 200 });
    }
    return new Response(
      JSON.stringify({ name: 'net1', front_man: 'a', tools: [{ name: 'a', instructions: 'hi', tools: [] }] }),
      { status: 200 },
    );
  };

  // 1. Default mode blocks cross-origin entry.hocon even when requestConsent returns true
  const loaderStrict = new PeerLoader({
    fetchImpl: mockFetch,
    requestConsent: async () => true,
  });
  await assert.rejects(
    () => loaderStrict.loadPeerNetwork({ peerBaseUrl: consentedOrigin, networkName: 'net1' }),
    PeerOriginViolationError,
  );
  assert.equal(fetchedUrls.length, 1);
  assert.equal(fetchedUrls[0].redirect, 'error');

  // 2. With allowCrossOriginHocon: true, explicit consent is STILL required for the second origin
  const askedOrigins = [];
  const loaderConsent = new PeerLoader({
    fetchImpl: mockFetch,
    allowCrossOriginHocon: true,
    requestConsent: async ({ origin }) => {
      askedOrigins.push(origin);
      return origin === consentedOrigin; // deny evilOrigin
    },
  });
  await assert.rejects(
    () => loaderConsent.loadPeerNetwork({ peerBaseUrl: consentedOrigin, networkName: 'net1' }),
    PeerConsentDeniedError,
  );
  assert.deepEqual(askedOrigins, [consentedOrigin, evilOrigin]);

  // 3. Real HTTP 302 cross-origin redirect from consented peer to unconsented target is blocked
  const targetServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ name: 'net1', front_man: 'a', tools: [{ name: 'a', instructions: 'x', tools: [] }] }));
  });
  await new Promise((r) => targetServer.listen(0, '127.0.0.1', r));
  const targetUrl = `http://127.0.0.1:${targetServer.address().port}`;

  const redirectServer = http.createServer((req, res) => {
    if (req.url === '/agent-manifest.json') {
      res.writeHead(302, { Location: `${targetUrl}/agent-manifest.json` });
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => redirectServer.listen(0, '127.0.0.1', r));
  const redirectUrl = `http://127.0.0.1:${redirectServer.address().port}`;

  try {
    const realLoader = new PeerLoader({ requestConsent: async () => true });
    await assert.rejects(
      () => realLoader.loadPeerNetwork({ peerBaseUrl: redirectUrl, networkName: 'net1' }),
    );
  } finally {
    await new Promise((r) => redirectServer.close(r));
    await new Promise((r) => targetServer.close(r));
  }

  // 4. Legitimate same-origin Site B peer still loads cleanly
  const siteB = createStaticSiteServer(path.join(REPO_ROOT, 'sites', 'openaw-research-peer'));
  await new Promise((r) => siteB.listen(0, '127.0.0.1', r));
  const siteBUrl = `http://127.0.0.1:${siteB.address().port}`;
  try {
    const okLoader = new PeerLoader({ requestConsent: async () => true });
    const loaded = await okLoader.loadPeerNetwork({
      peerBaseUrl: siteBUrl,
      networkName: 'openaw-research-peer',
    });
    assert.equal(loaded.network.name, 'openaw-research-peer');
  } finally {
    await new Promise((r) => siteB.close(r));
  }
});

test('serve-sites.js blocks sibling prefix traversal, percent-encoded traversal, and symlink escape', async () => {
  const base = await fs.mkdtemp(path.join(os.tmpdir(), 'wwaw-sites-'));
  const siteDir = path.join(base, 'site');
  const siblingSecretDir = path.join(base, 'site-secret');
  await fs.mkdir(siteDir, { recursive: true });
  await fs.mkdir(siblingSecretDir, { recursive: true });
  await fs.writeFile(path.join(siteDir, 'index.html'), '<h1>ok</h1>');
  await fs.writeFile(path.join(siblingSecretDir, 'secret.txt'), 'TOP_SECRET');
  await fs.symlink(path.join(siblingSecretDir, 'secret.txt'), path.join(siteDir, 'leak-link.txt'));

  const server = createStaticSiteServer(siteDir);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  const rawGet = (reqPath) => new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: reqPath }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
  });

  try {
    // Sibling prefix bypass: path.resolve('/tmp/.../site', '../site-secret/secret.txt')
    // previously passed startsWith('/tmp/.../site')! Must now return 403.
    const r1 = await rawGet('/../site-secret/secret.txt');
    assert.equal(r1.status, 403);
    assert.ok(!r1.body.includes('TOP_SECRET'));

    // Percent-encoded traversal -> 403
    const r2 = await rawGet('/%2e%2e/site-secret/secret.txt');
    assert.equal(r2.status, 403);
    assert.ok(!r2.body.includes('TOP_SECRET'));

    // Symlink escaping siteDir -> 403
    const r3 = await rawGet('/leak-link.txt');
    assert.equal(r3.status, 403);
    assert.ok(!r3.body.includes('TOP_SECRET'));

    // Normal file succeeds with nosniff
    const ok = await rawGet('/');
    assert.equal(ok.status, 200);
    assert.equal(ok.body, '<h1>ok</h1>');
    assert.equal(ok.headers['x-content-type-options'], 'nosniff');
  } finally {
    await new Promise((r) => server.close(r));
    await fs.rm(base, { recursive: true, force: true });
  }
});
