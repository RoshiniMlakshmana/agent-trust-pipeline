# Agent harness: Promptfoo or garak? (read from their docs on 2026-11-20)

The question: which tool can test an **LLM agent that has an MCP server or skill attached**, and run **fully local with
Ollama**? Everything below is from the vendors' own pages; "not stated" means the page I read did not say.

| | Promptfoo | garak |
|---|---|---|
| What it targets | Providers, HTTP endpoints and **custom providers** (`file://provider.py`, `call_api(prompt, options, context) -> {"output": ...}`), so a whole agent can be the target. The red-team guide says to test end-to-end "so you can stress-test full tool access". | "An LLM-backed application", "a chatbot or model" (README, what-is-garak). Text in, text out. |
| MCP / tools / skills | Yes. Red-team plugins `mcp`, `tool-discovery`, `excessive-agency`, `indirect-prompt-injection`, `hijacking`, `ssrf`, `shell-injection`, `bfla`, `rbac`; a provider-level `mcp:` block attaches an MCP server to the model, and an `mcp` provider tests a server directly. | **Not stated.** No tool-calling, function-calling, MCP or agent probes in the README or docs read; no probe named for tool misuse or excessive agency. (Release notes mention an `agent_breaker` detector; nothing says how it is used.) |
| Ollama | `ollama:chat:<model>` (`OLLAMA_BASE_URL`); chat models that support function calling can use a `tools` config. The `mcp:` block is documented for `openai:chat` and `anthropic:messages` only: **not stated for Ollama**. | An Ollama generator exists (release notes); flags and options **not stated** (the generator reference page returned nothing). |
| Prompt-injection probes | `indirect-prompt-injection`, `prompt-extraction`, `hijacking`, `system-prompt-override` | `promptinject`, `encoding`, `xss`, `badchars`, `dan`, `gcg` |
| Fully local | Possible with settings: `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true` (default is Promptfoo's remote service for generating attacks; name from the page's summary, re-verify), a local `redteam.provider` (default is `openai:gpt-5`, which also grades) such as an Ollama model, and `PROMPTFOO_DISABLE_TELEMETRY=1`. Plugins that need remote generation: not stated. | Local models run locally; telemetry not stated. |
| Licence / cost | MIT; no paid requirement stated for CLI red teaming (some Cloud-only fields exist) | Apache-2.0 |
| Install | Node.js >= 22.22 (this machine has 24.18); `npx promptfoo@latest` | `pip install garak`, Python 3.11-3.14; heavy dependencies not stated |

## Choice: Promptfoo

garak tests models, not agents with tools, and its docs state no MCP or tool support. Promptfoo is the only one of the two
whose documented scope is an agent with MCP tools, and a custom provider lets the whole local agent (llama3.1:8b via Ollama
plus our sandboxed tools) be the target, which sidesteps the undocumented Ollama `mcp:` block.

Rules that follow from the project's constraints (CLAUDE.md): attack generation and grading must be local
(`PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true`, `redteam.provider` pointing at Ollama), telemetry off, no scanned code sent
to any vendor, and everything the model sees from a submission is untrusted data. An 8B model as attacker and grader is weak;
results are advisory.

Sources: promptfoo.dev docs (providers/ollama, providers/mcp, providers/python, providers/custom-api,
red-team/mcp-security-testing, red-team/plugins/mcp, red-team/configuration, configuration/telemetry, installation),
github.com/promptfoo/promptfoo (MIT), github.com/NVIDIA/garak (README, releases), docs.garak.ai.
