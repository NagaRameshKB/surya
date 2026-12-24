# SURYA compatibility matrix

Written by the nightly [compatibility suite](https://github.com/NagaRameshKB/surya/blob/main/docs/runbooks/compatibility.md) ([this run](https://github.com/NagaRameshKB/surya/actions/runs/51615005700)). "Not run" is not a pass.
The suite marks every model as trusted for tool results so that it can test it. That is not a security rating.

## Model providers

Last run: 2026-12-24

| Name | Version | Completion | Streaming | Tool calls | Failover | Caching | Human approval |
|---|---|---|---|---|---|---|---|
| OpenAI | gpt-6-luna | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Google Gemini | gemini-3&#46;5-flash-lite | ✅ pass | ❌ **fail** | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Anthropic | claude-haiku-5-5 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Anthropic | claude-sonnet-5-5 | n/a | n/a | ✅ pass | n/a | n/a | n/a |

Notes:

- Google Gemini gemini-3&#46;5-flash-lite, Streaming: the text came in 1 chunk
- Anthropic claude-sonnet-5-5, Caching, Completion, Failover, Human approval, Streaming: see the provider&#39;s other model

## Local model servers

Last run: 2026-12-24

| Name | Version | Completion | Streaming | Tool calls | Failover | Caching | Human approval |
|---|---|---|---|---|---|---|---|
| Ollama &#40;local&#41; | qwen3&#58;1&#46;7b | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |

## Local model servers (vLLM)

Last run: 2026-12-24

| Name | Version | Run |
|---|---|---|
| The llm-vllm tests |  | ❌ **fail** |

Notes:

- The llm-vllm tests , all checks: the job left no results

## MCP servers

Last run: 2026-12-24

| Name | Version | Discovery | Read call | Approved write | Bad arguments | Audit trail |
|---|---|---|---|---|---|---|
| Everything &#40;reference server&#41; | 2&#46;5&#46;0 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Filesystem | 2&#46;5&#46;0 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Memory | 2&#46;2&#46;4 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Sequential Thinking | 2&#46;2&#46;2 | ✅ pass | n/a | ✅ pass | ✅ pass | ✅ pass |
| Git | 2026&#46;12&#46;18 | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Fetch | 2026&#46;12&#46;18 | ✅ pass | ✅ pass | n/a | ✅ pass | ✅ pass |
| Time | 2026&#46;12&#46;18 | ✅ pass | ✅ pass | n/a | ✅ pass | ✅ pass |
| GitHub | 1&#46;14&#46;0 | ✅ pass | ✅ pass | n/a | ✅ pass | ✅ pass |
| Playwright | 0&#46;0&#46;88 | ✅ pass | n/a | ✅ pass | ✅ pass | ✅ pass |
| Cloudflare Docs &#40;hosted&#41; | hosted | ✅ pass | ✅ pass | n/a | ✅ pass | ✅ pass |

Notes:

- Sequential Thinking 2&#46;2&#46;2, Read call: the server has no read-only tool in this suite
- Fetch 2026&#46;12&#46;18, Approved write: the server has read-only tools
- Time 2026&#46;12&#46;18, Approved write: the server has read-only tools
- GitHub 1&#46;14&#46;0, Approved write: run with --read-only
- Playwright 0&#46;0&#46;88, Read call: the server has no read-only tool in this suite
- Cloudflare Docs &#40;hosted&#41; hosted, Approved write: the server has read-only tools
