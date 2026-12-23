# SURYA compatibility matrix

Written by the nightly [compatibility suite](https://github.com/NagaRameshKB/surya/blob/main/docs/runbooks/compatibility.md) ([this run](https://github.com/NagaRameshKB/surya/actions/runs/51280403333)). "Not run" is not a pass.
The suite marks every model as trusted for tool results so that it can test it. That is not a security rating.

## Model providers

Last run: 2026-12-23

| Name | Version | Completion | Streaming | Tool calls | Failover | Caching | Human approval |
|---|---|---|---|---|---|---|---|
| OpenAI | gpt-6-luna | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Google Gemini | gemini-3&#46;5-flash-lite | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass | ✅ pass |
| Anthropic | claude-haiku-5-5 | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Anthropic | claude-sonnet-5-5 | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |

Notes:

- Anthropic claude-haiku-5-5, all checks: no key
- Anthropic claude-sonnet-5-5, all checks: no key

## Local model servers

Last run: 2026-12-23

| Name | Version | Completion | Streaming | Tool calls | Failover | Caching | Human approval |
|---|---|---|---|---|---|---|---|
| Ollama &#40;local&#41; | qwen3&#58;1&#46;7b | ❌ **fail** | ❌ **fail** | ❌ **fail** | ❌ **fail** | ❌ **fail** | ❌ **fail** |
| vLLM &#40;local&#41; | &#8211; | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |

Notes:

- Ollama &#40;local&#41; qwen3&#58;1&#46;7b, Tool calls: stream false&#58; surya-gw answered HTTP 503 &#123;&#34;error&#34;&#58;&#123;&#34;message&#34;&#58;&#34;governance service unavailable&#34;&#44;&#34;type&#34;&#58;&#34;unavailable&#34;&#125;&#125;
- Ollama &#40;local&#41; qwen3&#58;1&#46;7b, Caching, Completion, Failover, Human approval, Streaming: surya-gw answered HTTP 503 &#123;&#34;error&#34;&#58;&#123;&#34;message&#34;&#58;&#34;governance service unavailable&#34;&#44;&#34;type&#34;&#58;&#34;unavailable&#34;&#125;&#125;
- vLLM &#40;local&#41; &#8211;, all checks: no machine that can serve it yet

## MCP servers

Last run: 2026-12-23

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
| Playwright | 0&#46;0&#46;88 | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |
| Cloudflare Docs &#40;hosted&#41; | hosted | ❌ **fail** | ⚪ not run | ⚪ not run | ⚪ not run | ⚪ not run |

Notes:

- Sequential Thinking 2&#46;2&#46;2, Read call: the server has no read-only tool in this suite
- Fetch 2026&#46;12&#46;18, Approved write: the server has read-only tools
- Time 2026&#46;12&#46;18, Approved write: the server has read-only tools
- GitHub 1&#46;14&#46;0, Approved write: run with --read-only
- Playwright 0&#46;0&#46;88, Discovery: the server did not listen within 30 s
- Cloudflare Docs &#40;hosted&#41; hosted, Discovery: 0 of 1 tools listed&#59; quarantined&#58; cloudflare-docs&#47;search&#95;cloudflare&#95;documentation &#91;&#34;input schema differs from the signed manifest&#34;&#93;
