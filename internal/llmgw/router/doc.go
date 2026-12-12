// Package router selects model candidates by task complexity, latency SLA, remaining budget
// and input trust. Tainted input is only ever routed to injection-hardened models; when no
// safe candidate exists the router returns an error instead of a weaker choice. (M2)
package router
