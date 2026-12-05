# Demo Script — openAW × WWAW Browser Runtime (<2 Minutes)

- **0:00–0:20 (Problem & Architecture):** Show `sites/openaw-auditor/` and `sites/openaw-research-peer/` running as pure static CORS origins (`:4101` and `:4102`) with zero proprietary backend.
- **0:20–0:50 (Pre-Execution Validation & Sovereignty):** Show the Obsidian UI router selector switching between BYOK (Mozilla Otari / OpenAI) and Local Sovereign (`awnode` / Ollama), highlighting that API keys never leave the caller's router.
- **0:50–1:25 (Live Section 3.2 Cross-Origin Composition):** Click "Validate Site + Peer Manifests", approve the per-hop origin consent prompt for `:4102`, and show Site A delegating to Site B's `openaw-research-peer` inside the caller's browser while `sly_data` strips private fields.
- **1:25–1:55 (Conformance Proof):** Run `npm test` showing all 6 WWAW MVP Profile 0.3 conformance tests passing in <1 second (validation before LLM call, dual-origin CORS, zero credential leakage, write-timeout `unknown_outcome`, and budget limits).
