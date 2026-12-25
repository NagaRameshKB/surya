package killswitch

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// The off switch of one agent in one environment (docs/design/agent-registration.md, section 10).

// agentRE is the form of a registered agent's name (surya.agent_registry).
var agentRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// issuerAgentStop marks run halts that resuming an agent wrote for its old runs.
const issuerAgentStop = "agent-stop"

// errStopped ends a write that finds the agent already stopped.
var errStopped = errors.New("killswitch: already stopped")

// AgentHalt is a stop in force.
type AgentHalt struct {
	Agent     string    `json:"agent"`
	Reason    string    `json:"reason"`
	StoppedBy string    `json:"stopped_by"` // subject only
	StoppedAt time.Time `json:"stopped_at"`
	Automatic bool      `json:"automatic,omitempty"` // by the sentinel: a security reviewer resumes it
}

// AgentKey is the KV key (and State key) of an agent: agent.<tenant>.<env>.<name>. A name that
// no registered agent can have has no key.
func AgentKey(tenantID, environmentID, agent string) string {
	if tenantID == "" || environmentID == "" || !agentRE.MatchString(agent) {
		return ""
	}
	return agentKeyPrefix + tenantID + "." + environmentID + "." + agent
}

// ApplyAgent records the value of an agent key seen at KV revision rev. Only a verified, current
// RESUMED value for this very agent, confirmed by two people, lets it run again; a deleted,
// forged or replayed value stops it (see ApplyGlobal for the sequence check).
func (s *State) ApplyAgent(key string, raw []byte, rev uint64, deleted bool) {
	if !strings.HasPrefix(key, agentKeyPrefix) {
		return
	}
	h := AgentHalt{Agent: key[strings.LastIndexByte(key, '.')+1:], Reason: "unverified halt value"}
	resumed := false
	if p, ok := s.agentValue(key, raw); ok && !deleted {
		resumed = p.GetAction() == suryav1.HaltAction_HALT_ACTION_RESUMED && confirmed(p) && p.GetSeq() >= rev
		if p.GetAction() == suryav1.HaltAction_HALT_ACTION_HALT {
			h.Reason, h.StoppedBy, h.StoppedAt = p.GetReason(), subjectOf(p.GetIssuedBy()), time.UnixMilli(p.GetIssuedAtUnixMs()).UTC()
			h.Automatic = automatic(p.GetIssuedBy())
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if resumed {
		delete(s.agents, key)
		return
	}
	s.agents[key] = h
	s.cancelLocked(key, false, ErrAgentHalted)
}

// agentValue verifies raw as a value written for key.
func (s *State) agentValue(key string, raw []byte) (*suryav1.HaltPayload, bool) {
	p, err := s.Verify(raw)
	return p, err == nil && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_AGENT &&
		AgentKey(p.GetTenantId(), p.GetEnvironmentId(), p.GetAgent()) == key
}

// AgentHalts lists the stopped agents of one environment, by name.
func (s *State) AgentHalts(tenantID, environmentID string) []AgentHalt {
	prefix, out := agentKeyPrefix+tenantID+"."+environmentID+".", []AgentHalt{}
	s.mu.RLock()
	for k, h := range s.agents {
		if strings.HasPrefix(k, prefix) {
			out = append(out, h)
		}
	}
	s.mu.RUnlock()
	slices.SortFunc(out, func(a, b AgentHalt) int { return strings.Compare(a.Agent, b.Agent) })
	return out
}

// HaltAgent stops one agent in the caller's tenant and environment (action run.halt): its calls
// in progress are cancelled and new calls and runs are refused, until ResumeAgent. It does not
// ask PostgreSQL whether the agent exists, because it must work while the database is down. An
// agent that is already stopped keeps its first stop, so stopping it again never decides who
// may resume it.
func (c *Controller) HaltAgent(ctx context.Context, agent, reason string) (Receipt, error) {
	p, key, err := c.agentScope(ctx, agent)
	if err != nil {
		return Receipt{}, err
	}
	if err := c.authorize(ctx, "run.halt", p, ""); err != nil {
		return Receipt{}, err
	}
	return c.haltAgent(ctx, p, key, agent, p.Actor(), reason, "")
}

// StopAgent is HaltAgent for the platform itself (the sentinel): no authz, a system actor in the audit.
func (c *Controller) StopAgent(ctx context.Context, agent, issuer, reason string) (Receipt, error) {
	p, key, err := c.agentScope(ctx, agent)
	if err != nil {
		return Receipt{}, err
	}
	return c.haltAgent(ctx, p, key, agent, issuer, reason, issuer)
}

// automatic tells the platform's own stops from people's, whose actor is <issuer>#<subject>.
func automatic(issuedBy string) bool { return issuedBy != "" && !strings.Contains(issuedBy, "#") }

func (c *Controller) haltAgent(ctx context.Context, p tenancy.Principal, key, agent, issuer, reason, system string) (Receipt, error) {
	rc := c.auditFirst(ctx, audit.Event{Type: "killswitch.halt", SystemActor: system, Payload: map[string]any{
		"scope": "agent", "agent": agent, "reason": reason, "issued_by": issuer,
	}})
	err := c.write(ctx, c.agents, key, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_AGENT, Action: suryav1.HaltAction_HALT_ACTION_HALT,
		TenantId: p.TenantID, EnvironmentId: p.EnvironmentID, EnvKind: p.EnvKind, Agent: agent,
		Reason: reason, IssuedBy: issuer,
	}, func(cur jetstream.KeyValueEntry) error {
		if v, ok := c.agentEntry(key, cur); ok && v.GetAction() == suryav1.HaltAction_HALT_ACTION_HALT {
			return errStopped
		}
		return nil
	})
	if errors.Is(err, errStopped) {
		err = nil
	}
	return rc, err
}

// ResumeAgent lets a stopped agent work again (action agent.resume): only someone other than the
// person who stopped it, with a strong factor in prod; after an automatic stop, a security
// reviewer (action agent.resume_automatic). The runs it had are ended first, so none
// of them continues. The audit append comes before the write and its failure aborts it. A value
// that does not verify cannot be resumed, since nobody knows who stopped the agent: stop it again first.
func (c *Controller) ResumeAgent(ctx context.Context, agent, reason string) error {
	p, key, err := c.agentScope(ctx, agent)
	if err != nil {
		return err
	}
	e, err := c.agents.Get(ctx, key)
	if err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return errors.Join(ErrUnavailable, err)
	}
	by := ""
	if v, ok := c.agentEntry(key, e); ok && v.GetAction() == suryav1.HaltAction_HALT_ACTION_HALT {
		by = v.GetIssuedBy()
	}
	action := "agent.resume"
	if automatic(by) {
		action = "agent.resume_automatic"
	}
	if err := c.authorize(ctx, action, p, subjectOf(by)); err != nil {
		return err
	}
	if by == "" {
		return ErrNotFound
	}
	if by == p.Actor() {
		return fmt.Errorf("%w: a second person must resume the agent", ErrForbidden)
	}
	if c.cfg.EndRuns != nil {
		if err := c.cfg.EndRuns(ctx, agent, func(id string) error {
			_, err := c.SuspendRun(ctx, id, issuerAgentStop, "its agent was stopped")
			return err
		}); err != nil {
			return errors.Join(ErrUnavailable, err)
		}
	}
	if err := c.cfg.Audit.Record(ctx, audit.Event{Type: "killswitch.agent.resume", Payload: map[string]any{
		"agent": agent, "stopped_by": by, "reason": reason,
	}}); err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return c.write(ctx, c.agents, key, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_AGENT, Action: suryav1.HaltAction_HALT_ACTION_RESUMED,
		TenantId: p.TenantID, EnvironmentId: p.EnvironmentID, EnvKind: p.EnvKind, Agent: agent,
		Reason: reason, IssuedBy: p.Actor(), ConfirmedBy: []string{by, p.Actor()},
	}, func(cur jetstream.KeyValueEntry) error {
		switch v, ok := c.agentEntry(key, cur); {
		case ok && cur.Revision() == e.Revision():
			return nil // still the stop that was checked above
		case ok && v.GetAction() == suryav1.HaltAction_HALT_ACTION_RESUMED && v.GetIssuedBy() == p.Actor():
			return nil // this resume, which landed past its sequence number: write it again
		}
		return fmt.Errorf("%w: the stop changed meanwhile", ErrUnavailable)
	})
}

// agentEntry is the verified value of e, if there is one.
func (c *Controller) agentEntry(key string, e jetstream.KeyValueEntry) (*suryav1.HaltPayload, bool) {
	if e == nil {
		return nil, false
	}
	return NewState(c.cfg.Trusted, 0, nil).agentValue(key, e.Value())
}

func (c *Controller) agentScope(ctx context.Context, agent string) (p tenancy.Principal, key string, err error) {
	if p, err = tenancy.From(ctx); err != nil {
		return p, "", errors.Join(ErrForbidden, err)
	}
	if key = AgentKey(p.TenantID, p.EnvironmentID, agent); key == "" {
		return p, "", fmt.Errorf("%w: not an agent name", ErrBadRequest)
	}
	return p, key, nil
}
