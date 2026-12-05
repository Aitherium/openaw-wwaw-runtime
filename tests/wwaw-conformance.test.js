import { describe, expect, it, afterAll, beforeAll } from 'vitest';
import path from 'node:path';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import {
  validateAgentManifest,
  validateNetworkDefinition,
  WwawValidationError,
} from '../src/runtime/validator.js';
import { filterSlyDataDownstream, mergeSlyDataUpstream } from '../src/runtime/slyData.js';
import { BudgetExceededError, ExecutionBudget } from '../src/runtime/limits.js';
import { PeerConsentDeniedError, PeerLoader, PeerNetworkNotFoundError } from '../src/runtime/peerLoader.js';
import { SiteActionDispatcher } from '../src/runtime/actions.js';
import { RouterClient } from '../src/runtime/routerClient.js';
import { WwawEngine } from '../src/runtime/engine.js';
import { createStaticSiteServer } from '../tools/serve-sites.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

describe('WWAW MVP Profile 0.3 Conformance Suite', () => {
  let siteAServer;
  let siteBServer;
  let siteAUrl;
  let siteBUrl;
  const peerHeadersSeen = [];

  beforeAll(async () => {
    siteAServer = createStaticSiteServer(path.join(REPO_ROOT, 'sites', 'openaw-auditor'));
    siteBServer = createStaticSiteServer(path.join(REPO_ROOT, 'sites', 'openaw-research-peer'), {
      onRequest: (req) => peerHeadersSeen.push({ url: req.url, headers: { ...req.headers } }),
    });
    await new Promise((resolve) => siteAServer.listen(0, '127.0.0.1', resolve));
    await new Promise((resolve) => siteBServer.listen(0, '127.0.0.1', resolve));
    siteAUrl = `http://127.0.0.1:${siteAServer.address().port}`;
    siteBUrl = `http://127.0.0.1:${siteBServer.address().port}`;
  });

  afterAll(async () => {
    await new Promise((resolve) => siteAServer.close(resolve));
    await new Promise((resolve) => siteBServer.close(resolve));
  });

  it('1. Pre-execution validator rejects unresolved env vars, dangling refs, and executable code BEFORE any LLM call', async () => {
    let llmCalls = 0;
    const mockRouter = {
      async complete() {
        llmCalls += 1;
        return { content: 'should never run', toolCalls: [] };
      },
    };
    const engine = new WwawEngine({ routerClient: mockRouter });

    const malformed = {
      name: 'bad-net',
      front_man: 'missing_agent',
      tools: [
        {
          name: 'agent_a',
          instructions: 'Use ${SECRET_TOKEN} and call missing_tool',
          tools: ['missing_tool'],
          python_code: 'import os; os.system("id")',
        },
      ],
    };

    await expect(engine.runNetwork({ network: malformed, prompt: 'test' })).rejects.toThrow(WwawValidationError);
    expect(llmCalls).toBe(0);
  });

  it('2. Published Site A and Site B artifacts pass strict WWAW 0.3 manifest & network validation with CORS headers', async () => {
    const respA = await fetch(`${siteAUrl}/agent-manifest.json`);
    expect(respA.headers.get('access-control-allow-origin')).toBe('*');
    const manifestA = await respA.json();
    expect(validateAgentManifest(manifestA).valid).toBe(true);

    const netA = await (await fetch(`${siteAUrl}/networks/auditor.json`)).json();
    expect(validateNetworkDefinition(netA).valid).toBe(true);

    const respB = await fetch(`${siteBUrl}/agent-manifest.json`);
    expect(respB.headers.get('access-control-allow-origin')).toBe('*');
    const manifestB = await respB.json();
    expect(validateAgentManifest(manifestB).valid).toBe(true);
  });

  it('3. Section 3.2 cross-origin peer loader enforces consent, exact-match fail-closed lookup, and NEVER leaks visitor API keys', async () => {
    // 3a. Consent denial fails closed
    const deniedLoader = new PeerLoader({ requestConsent: async () => false });
    await expect(
      deniedLoader.loadPeerNetwork({ peerBaseUrl: siteBUrl, networkName: 'openaw-research-peer' }),
    ).rejects.toThrow(PeerConsentDeniedError);

    // 3b. Exact-match miss fails closed
    const grantedLoader = new PeerLoader({ requestConsent: async () => true });
    await expect(
      grantedLoader.loadPeerNetwork({ peerBaseUrl: siteBUrl, networkName: 'nonexistent-peer' }),
    ).rejects.toThrow(PeerNetworkNotFoundError);

    // 3c. End-to-end two-origin composition with RouterClient holding a secret BYOK key
    const routerHeadersSeen = [];
    const mockFetch = async (url, init) => {
      routerHeadersSeen.push(init.headers);
      const body = JSON.parse(init.body);
      const sys = body.messages[0]?.content || '';
      if (sys.includes('openAW WWAW Conformance Auditor') && !body.messages.some((m) => m.content.includes('Tool outputs:'))) {
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: '',
                  tool_calls: [
                    {
                      function: {
                        name: 'peer:research_verifier',
                        arguments: JSON.stringify({ prompt: 'Verify Site B manifest' }),
                      },
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          choices: [{ message: { role: 'assistant', content: 'Verified across dual origins.' } }],
        }),
        { status: 200 },
      );
    };

    const router = new RouterClient({
      baseUrl: 'http://127.0.0.1:8098/v1',
      apiKey: 'sk-visitor-private-key-never-leak',
      model: 'bonsai2.5-27b',
      fetchImpl: mockFetch,
    });

    const netA = JSON.parse(
      await fs.readFile(path.join(REPO_ROOT, 'sites', 'openaw-auditor', 'networks', 'auditor.json'), 'utf-8'),
    );
    const engine = new WwawEngine({
      routerClient: router,
      peerLoader: grantedLoader,
      links: { research_verifier: { baseUrl: siteBUrl, network: 'openaw-research-peer' } },
    });

    const out = await engine.runNetwork({
      network: netA,
      prompt: 'Audit peer readiness',
      slyData: { target_site_url: siteBUrl, visitor_secret_note: 'top-secret', api_key: 'sk-never-pass' },
    });

    expect(out.text).toContain('Verified across dual origins');
    expect(out.trace.map((t) => t.network)).toEqual(['openaw-auditor', 'openaw-research-peer']);
    // Visitor API key went to router, NEVER to peer origin Site B
    expect(routerHeadersSeen[0].Authorization).toBe('Bearer sk-visitor-private-key-never-leak');
    for (const req of peerHeadersSeen) {
      expect(req.headers.authorization).toBeUndefined();
    }
  });

  it('4. Deny-by-default sly_data strips undeclared fields and credential keys both downstream and upstream', () => {
    const down = filterSlyDataDownstream(
      { target_site_url: 'https://example.org', private_note: 'secret', api_key: 'sk-123' },
      ['target_site_url', 'api_key'],
    );
    expect(down).toEqual({ target_site_url: 'https://example.org' });

    const up = mergeSlyDataUpstream(
      { local_only: true },
      { verified_claims: ['cors-ok'], injected_field: 'nope', token: 'bad' },
      ['verified_claims', 'token'],
    );
    expect(up).toEqual({ local_only: true, verified_claims: ['cors-ok'] });
  });

  it('5. Registered site write actions require confirmation and report unknown_outcome on timeout without blind retry', async () => {
    let handlerCalls = 0;
    const dispatcher = new SiteActionDispatcher({
      confirmWrite: async ({ destination, arguments: args }) => {
        expect(destination).toBe('same-origin:/local-bookmarks');
        expect(args.siteUrl).toBe('https://example.org');
        return true;
      },
      actions: {
        save_audit_bookmark: {
          isWrite: true,
          destination: 'same-origin:/local-bookmarks',
          timeoutMs: 30,
          inputSchema: {
            required: ['siteUrl', 'verdict'],
            properties: { siteUrl: { type: 'string' }, verdict: { type: 'string' } },
          },
          handler: async () => {
            handlerCalls += 1;
            await new Promise((r) => setTimeout(r, 120));
            return { saved: true };
          },
        },
      },
    });

    const res = await dispatcher.invoke('save_audit_bookmark', {
      siteUrl: 'https://example.org',
      verdict: 'pass',
    });
    expect(res.status).toBe('unknown_outcome');
    expect(res.retried).toBe(false);
    expect(handlerCalls).toBe(1);
  });

  it('6. Finite execution budget governor enforces maxDepth, maxInvocations, and maxRemoteCalls', () => {
    const budget = new ExecutionBudget({ maxDepth: 2, maxInvocations: 2, maxRemoteCalls: 1 });
    budget.enterInvocation(0);
    budget.leaveInvocation();
    budget.enterInvocation(1);
    budget.leaveInvocation();
    expect(() => budget.enterInvocation(1)).toThrow(BudgetExceededError);

    const depthBudget = new ExecutionBudget({ maxDepth: 1 });
    expect(() => depthBudget.enterInvocation(2)).toThrow(BudgetExceededError);

    budget.recordRemoteCall();
    expect(() => budget.recordRemoteCall()).toThrow(BudgetExceededError);
  });
});
