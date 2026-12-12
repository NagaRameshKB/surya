// Package llmgw is the provider-agnostic LLM gateway: OpenAI-compatible endpoints (vLLM,
// Ollama, llama.cpp, LM Studio, OpenAI) and the Anthropic Messages API behind one Provider
// interface, with per-model circuit breakers, failover that retries only before the first
// streamed token, and a halt hook checked on every chunk. Gateway composes authz, budget,
// audit, cache and router around each call; see docs/milestones/M2-design.md.
package llmgw
