/**
 * Pluggable OpenAI-compatible Browser LLM Router Client.
 * Supports BYOK cloud routers (OpenAI, OpenRouter, Mozilla Otari) AND
 * one-click sovereign local endpoints (awnode, awzeal, Ollama loopback).
 *
 * SECURITY INVARIANT: Visitor API keys are sent ONLY to the configured
 * routerBaseUrl and NEVER attached to peer-origin fetches or MCP calls.
 */

export const ROUTER_PRESETS = {
  local_awnode: {
    label: 'Local Sovereign (awnode / awzeal :8098)',
    baseUrl: 'http://127.0.0.1:8098/v1',
    model: 'bonsai2.5-27b',
    requiresKey: false,
  },
  local_dgx: {
    label: 'Local Sovereign (DGX / :8124)',
    baseUrl: 'http://127.0.0.1:8124/v1',
    model: 'aitherzeal-35b-dgx',
    requiresKey: false,
  },
  local_ollama: {
    label: 'Local Ollama (:11434)',
    baseUrl: 'http://127.0.0.1:11434/v1',
    model: 'qwen2.5:14b',
    requiresKey: false,
  },
  byok_otari: {
    label: 'Mozilla Otari / OpenAI-Compatible (BYOK)',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    requiresKey: true,
  },
};

export class RouterClient {
  constructor({ baseUrl, apiKey = '', model, fetchImpl = globalThis.fetch } = {}) {
    if (!baseUrl) {
      throw new Error('RouterClient requires baseUrl');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.model = model || 'bonsai2.5-27b';
    this.fetchImpl = fetchImpl;
  }

  async complete({ messages, tools = [], temperature = 0.2, signal } = {}) {
    const headers = {
      'Content-Type': 'application/json',
    };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    const body = {
      model: this.model,
      messages,
      temperature,
      ...(tools.length > 0 ? { tools } : {}),
    };
    const resp = await this.fetchImpl(`${this.baseUrl}/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal,
    });
    if (!resp.ok) {
      throw new Error(`LLM router error HTTP ${resp.status}`);
    }
    const data = await resp.json();
    const choice = data?.choices?.[0]?.message || { role: 'assistant', content: '' };
    return {
      content: choice.content || '',
      toolCalls: choice.tool_calls || [],
      usage: data?.usage || null,
    };
  }
}
