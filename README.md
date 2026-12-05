# openAW × WWAW Browser Runtime (WWAW MVP Profile 0.3)

Pure ES Module browser multi-agent runtime and dual-origin conformance showcase built for the **Open Agentic Web Challenge** (Cognizant / MIT Media Lab NANDA / Mozilla Otari / AWS).

## Highlights
- **100% Static, Zero Proprietary Server Runtime:** `sites/openaw-auditor/` and `sites/openaw-research-peer/` publish CORS-enabled `agent-manifest.json`, fully resolved data-only network JSON definitions, and `links.json`.
- **Strict Pre-Execution Validator (`src/runtime/validator.js`):** Rejects unresolved `${...}` substitutions, `include` directives, duplicate/dangling agent references, invalid `front_man`, and executable code keys BEFORE any LLM call.
- **Section 3.2 Cross-Origin Peer Loader (`src/runtime/peerLoader.js`):** Per-hop user consent modal, exact-match network lookup (fail closed on miss), and zero credential leakage to peer origins.
- **Deny-by-Default `sly_data` (`src/runtime/slyData.js`):** Explicit downstream/upstream field allow-lists with automatic credential key stripping.
- **Pluggable Local-First + BYOK Inference (`src/runtime/routerClient.js`):** Works with Mozilla Otari / OpenAI-compatible BYOK routers AND one-click local sovereign endpoints (`awnode` / `awzeal` / Ollama).
- **Safe Site Actions (`src/runtime/actions.js`):** JSON Schema validation, explicit write confirmation showing destination + arguments, and fail-closed `unknown_outcome` on write timeout (zero blind retries).

## Quickstart
```bash
npm install
npm test
npm run serve
```
Then open `http://127.0.0.1:4101` (Site A) composing live with `http://127.0.0.1:4102` (Site B).

## License
MIT — see [LICENSE](./LICENSE).
