# SURYA compatibility matrix

Written by the nightly [compatibility suite](https://github.com/NagaRameshKB/surya/blob/main/docs/runbooks/compatibility.md) ([this run](https://github.com/NagaRameshKB/surya/actions/runs/51631909556)). "Not run" is not a pass.
The suite marks every model as trusted for tool results so that it can test it. That is not a security rating.

## Model providers

Last run: 2026-12-24

| Name | Version | Completion | Streaming | Tool calls | Failover | Caching | Human approval |
|---|---|---|---|---|---|---|---|
| OpenAI | gpt-6-luna | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Google Gemini | gemini-3&#46;5-flash-lite | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Anthropic | claude-haiku-5-5 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Anthropic | claude-sonnet-5-5 | n/a | n/a | ✅ pass | n/a | n/a | n/a |

Notes:

- Anthropic claude-sonnet-5-5, Caching, Completion, Failover, Human approval, Streaming: see the provider&#39;s other model

## Local model servers

Last run: 2026-12-24

| Name | Version | Completion | Streaming | Tool calls | Failover | Caching | Human approval |
|---|---|---|---|---|---|---|---|
| Ollama &#40;local&#41; | qwen3&#58;1&#46;7b | ✅ pass | ✅ pass | ❌ **fail** | ✅ pass | ✅ pass | ✅ pass |
| vLLM &#40;local&#41; | qwen3-1&#46;7b | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |

Notes:

- Ollama &#40;local&#41; qwen3&#58;1&#46;7b, Tool calls: stream false&#58; 2 tool calls&#44; not 1

## MCP servers

Last run: 2026-12-24

| Name | Version | Discovery | Read call | Approved write | Bad arguments | Audit trail |
|---|---|---|---|---|---|---|
| Everything &#40;reference server&#41; | 2&#46;5&#46;0 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Filesystem | 2&#46;5&#46;0 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Memory | 2&#46;2&#46;4 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Sequential Thinking | 2&#46;2&#46;2 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Git | 2026&#46;12&#46;18 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Fetch | 2026&#46;12&#46;18 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Time | 2026&#46;12&#46;18 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| GitHub | 1&#46;14&#46;0 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Playwright | 0&#46;0&#46;88 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Cloudflare Docs &#40;hosted&#41; | hosted | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |

Notes:

- Filesystem 2&#46;5&#46;0, Discovery: 0 of 2 tools listed&#59; quarantined&#58; none
- Memory 2&#46;2&#46;4, Discovery: 0 of 2 tools listed&#59; quarantined&#58; none
- Sequential Thinking 2&#46;2&#46;2, Discovery: 0 of 1 tools listed&#59; quarantined&#58; none
- Git 2026&#46;12&#46;18, Discovery: 0 of 2 tools listed&#59; quarantined&#58; none
- Fetch 2026&#46;12&#46;18, Discovery: 0 of 1 tools listed&#59; quarantined&#58; none
- Time 2026&#46;12&#46;18, Discovery: 0 of 1 tools listed&#59; quarantined&#58; none
- GitHub 1&#46;14&#46;0, Discovery: 0 of 1 tools listed&#59; quarantined&#58; none
- Playwright 0&#46;0&#46;88, Discovery: 0 of 1 tools listed&#59; quarantined&#58; none
- Cloudflare Docs &#40;hosted&#41; hosted, Discovery: 0 of 1 tools listed&#59; quarantined&#58; none
