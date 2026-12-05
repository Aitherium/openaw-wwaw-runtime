/**
 * Browser Streamable HTTP MCP Client with per-hop origin consent gate.
 */

export class BrowserMcpClient {
  constructor({ fetchImpl = globalThis.fetch, requestConsent } = {}) {
    this.fetchImpl = fetchImpl;
    this.requestConsent = requestConsent;
    this.consentedOrigins = new Set();
  }

  async callTool({ endpointUrl, toolName, args = {}, purpose = 'MCP tool invocation' }) {
    const origin = new URL(endpointUrl).origin;
    if (!this.consentedOrigins.has(origin)) {
      if (typeof this.requestConsent !== 'function') {
        throw new Error(`Consent required for MCP origin ${origin}`);
      }
      const ok = await this.requestConsent({ origin, purpose: `${purpose}: ${toolName}` });
      if (!ok) {
        throw new Error(`User denied MCP consent for ${origin}`);
      }
      this.consentedOrigins.add(origin);
    }

    const resp = await this.fetchImpl(endpointUrl, {
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: `mcp-${Date.now()}`,
        method: 'tools/call',
        params: { name: toolName, arguments: args },
      }),
    });
    if (!resp.ok) {
      throw new Error(`MCP call HTTP ${resp.status}`);
    }
    return resp.json();
  }
}
