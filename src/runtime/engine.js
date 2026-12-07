/**
 * WWAW MVP Profile 0.3 Browser Multi-Agent Execution Engine.
 * Executes validated local and cross-origin peer networks inside the caller's
 * browser using the caller's own LLM router, strict sly_data isolation, and
 * finite execution budgets.
 */

import { validateNetworkDefinition } from './validator.js';
import { filterSlyDataDownstream, mergeSlyDataUpstream } from './slyData.js';
import { ExecutionBudget } from './limits.js';

export class ToolAuthorizationError extends Error {
  constructor(agentName, toolName) {
    super(`Agent "${agentName}" is not authorized to invoke undeclared tool "${toolName}"`);
    this.name = 'ToolAuthorizationError';
    this.agentName = agentName;
    this.toolName = toolName;
  }
}

export class WwawEngine {
  constructor({ routerClient, peerLoader = null, actionDispatcher = null, links = {}, budgetOptions = {} }) {
    this.routerClient = routerClient;
    this.peerLoader = peerLoader;
    this.actionDispatcher = actionDispatcher;
    this.links = links;
    this.budgetOptions = budgetOptions;
  }

  async runNetwork({
    network,
    prompt,
    slyData = {},
    depth = 0,
    budget = null,
    trace = [],
    actionDispatcher = this.actionDispatcher,
    links = this.links,
  }) {
    // MUST validate BEFORE any LLM call
    const validation = validateNetworkDefinition(network);
    const activeBudget = budget || new ExecutionBudget(this.budgetOptions);
    const activeActionDispatcher = actionDispatcher;
    const activeLinks = links && typeof links === 'object' ? links : {};
    const agentsByName = new Map(network.tools.map((a) => [a.name, a]));

    const executeAgent = async (agentName, agentPrompt, currentSly, currentDepth) => {
      activeBudget.enterInvocation(currentDepth);
      try {
        const agent = agentsByName.get(agentName);
        if (!agent) {
          throw new Error(`Agent "${agentName}" not found in network "${network.name}"`);
        }

        const allowedTools = new Set(Array.isArray(agent.tools) ? agent.tools : []);
        const messages = [
          { role: 'system', content: agent.instructions },
          { role: 'user', content: agentPrompt },
        ];
        const toolSpecs = (agent.tools || []).map((t) => ({
          type: 'function',
          function: {
            name: t,
            description: `Invoke ${t}`,
            parameters: {
              type: 'object',
              properties: { prompt: { type: 'string' }, args: { type: 'object' } },
            },
          },
        }));

        const reply = await this.routerClient.complete({ messages, tools: toolSpecs });
        trace.push({ network: network.name, agent: agentName, depth: currentDepth, toolCalls: reply.toolCalls.length });

        let nextSly = structuredClone(currentSly);
        if (!reply.toolCalls || reply.toolCalls.length === 0) {
          return { text: reply.content, slyData: nextSly };
        }

        const toolResults = [];
        for (const call of reply.toolCalls) {
          const target = call?.function?.name || '';
          if (!target || !allowedTools.has(target)) {
            throw new ToolAuthorizationError(agentName, target);
          }

          let parsedArgs;
          if (typeof call?.function?.arguments === 'string') {
            try {
              parsedArgs = JSON.parse(call.function.arguments || '{}');
            } catch {
              throw new Error(`Invalid JSON arguments for tool "${target}"`);
            }
          } else {
            parsedArgs = call?.function?.arguments || {};
          }

          if (target.startsWith('peer:')) {
            const peerAlias = target.slice('peer:'.length);
            const peerSpec = Object.hasOwn(activeLinks, peerAlias) ? activeLinks[peerAlias] : null;
            if (!peerSpec || !this.peerLoader) {
              throw new Error(`Unresolved peer link "${peerAlias}"`);
            }
            const policy = agent.sly_data_policy || {};
            const downstreamSly = filterSlyDataDownstream(nextSly, policy.allow_downstream || []);
            const loaded = await this.peerLoader.loadPeerNetwork({
              peerBaseUrl: peerSpec.baseUrl,
              networkName: peerSpec.network,
              purpose: `Delegation from ${agentName} to peer ${peerAlias}`,
            });
            // Isolate untrusted cross-origin peer network: zero ambient host
            // actionDispatcher or host peer links may be inherited.
            const peerRes = await this.runNetwork({
              network: loaded.network,
              prompt: parsedArgs.prompt || agentPrompt,
              slyData: downstreamSly,
              depth: currentDepth + 1,
              budget: activeBudget,
              trace,
              actionDispatcher: null,
              links: {},
            });
            nextSly = mergeSlyDataUpstream(nextSly, peerRes.slyData, policy.allow_upstream || []);
            toolResults.push({ tool: target, output: peerRes.text });
          } else if (target.startsWith('action:')) {
            const actionName = target.slice('action:'.length);
            if (!activeActionDispatcher) {
              throw new Error(`No SiteActionDispatcher configured for ${actionName}`);
            }
            const actionRes = await activeActionDispatcher.invoke(actionName, parsedArgs.args || parsedArgs);
            toolResults.push({ tool: target, output: JSON.stringify(actionRes) });
          } else {
            const sub = await executeAgent(target, parsedArgs.prompt || agentPrompt, nextSly, currentDepth + 1);
            nextSly = sub.slyData;
            toolResults.push({ tool: target, output: sub.text });
          }
        }

        const finalReply = await this.routerClient.complete({
          messages: [
            ...messages,
            { role: 'assistant', content: reply.content || '' },
            { role: 'user', content: `Tool outputs:\n${JSON.stringify(toolResults)}` },
          ],
        });
        return { text: finalReply.content, slyData: nextSly };
      } finally {
        activeBudget.leaveInvocation();
      }
    };

    const result = await executeAgent(validation.frontMan, prompt, slyData, depth);
    return {
      text: result.text,
      slyData: result.slyData,
      trace,
      budget: activeBudget.snapshot(),
    };
  }
}
