package console

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// UnregisteredWindow is how far back the list of unregistered logins looks.
const UnregisteredWindow = 30 * 24 * time.Hour

// UnregisteredLogin is a login that called models or tools without belonging to a registered
// agent: it is refused where the environment requires registration.
type UnregisteredLogin struct {
	Issuer     string    `json:"issuer"`
	Subject    string    `json:"subject"`
	Agents     []string  `json:"agents"` // the names it used, as it claimed them
	Tools      []string  `json:"tools"`
	ModelCalls int64     `json:"model_calls"`
	SpentMicro int64     `json:"spent_micro_usd"`
	LastUse    time.Time `json:"last_use"`
	Draft      string    `json:"draft"` // an agent.v1 file to complete, with the tools it used
}

// Unregistered is the environment's setting and whom "required" refuses or would refuse.
type Unregistered struct {
	Registration string              `json:"agent_registration"`
	WindowDays   int                 `json:"window_days"`
	Logins       []UnregisteredLogin `json:"logins"`
}

// Unregistered lists the callers of the last 30 days without a registered agent, latest first
// (at most 200). It reads the audit ledger, so calls are neither slowed down nor missed.
func (s *Service) Unregistered(ctx context.Context) (Unregistered, error) {
	if _, err := s.authorize(ctx, "agent.read"); err != nil {
		return Unregistered{}, err
	}
	bound, err := s.Registry.BoundLogins(ctx)
	if err != nil {
		return Unregistered{}, err
	}
	out := Unregistered{WindowDays: int(UnregisteredWindow / (24 * time.Hour)), Logins: []UnregisteredLogin{}}
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT agent_registration FROM surya.environments
			WHERE id = surya.current_environment()`).Scan(&out.Registration); err != nil {
			return err
		}
		// The ledger is tenant-scoped; the environment filter is explicit here. SURYA's own agents
		// (surya://) are in the agent list. Names are the caller's text: only the first 20 count.
		rows, err := tx.Query(ctx, `SELECT split_part(actor, '#', 1), substr(actor, strpos(actor, '#') + 1),
			coalesce((array_agg(DISTINCT p ->> 'agent') FILTER (WHERE p ->> 'agent' <> ''))[1:20], '{}'),
			coalesce((array_agg(DISTINCT p ->> 'tool') FILTER (WHERE event_type = 'tool.call'))[1:200], '{}'),
			count(*) FILTER (WHERE event_type = 'llm.invoke'),
			coalesce(sum((p ->> 'cost_micro_usd')::bigint) FILTER (WHERE event_type = 'llm.complete'), 0)::bigint, max(occurred_at)
			FROM (SELECT actor, event_type, occurred_at, payload::jsonb AS p FROM surya.audit_records
				WHERE environment_id = surya.current_environment() AND occurred_at >= $1 AND actor NOT LIKE 'surya://%'
				  AND event_type IN ('llm.invoke', 'llm.complete', 'llm.cache_hit', 'tool.call', 'run.register')) calls
			WHERE NOT (actor = ANY($2)) GROUP BY actor ORDER BY max(occurred_at) DESC, actor LIMIT 200`,
			s.now().Add(-UnregisteredWindow), bound)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l UnregisteredLogin
			if err := rows.Scan(&l.Issuer, &l.Subject, &l.Agents, &l.Tools, &l.ModelCalls, &l.SpentMicro, &l.LastUse); err != nil {
				return err
			}
			l.Draft = draftRecord(l)
			out.Logins = append(out.Logins, l)
		}
		return rows.Err()
	})
	return out, err
}

var agentNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// draftRecord is an agent file with what SURYA saw. What only the team knows is left empty, so
// the draft does not validate until someone has filled it in.
func draftRecord(l UnregisteredLogin) string {
	name := ""
	for _, a := range l.Agents {
		if agentNameRE.MatchString(a) {
			name = a
			break
		}
	}
	var b strings.Builder
	b.WriteString("apiVersion: surya.dev/v1\nkind: Agent\nname: " + name + "\nruntime: external\n" +
		"purpose:    # what it is for\nowner:\n  team:\n  contact:\n  operators: []\n")
	if len(l.Tools) == 0 {
		b.WriteString("tools: []\n")
	} else {
		b.WriteString("tools:    # what it used; remove what it does not need\n")
	}
	for _, t := range l.Tools { // names from the signed registry
		b.WriteString("  - tool: " + t + "\n")
	}
	b.WriteString("budget: {monthly_limit_micro_usd: , per_run_limit_micro_usd: }\n" +
		"limits: {max_run_minutes: , max_tool_calls: }\nartifact:\n  version:\n  review_url:\n")
	return b.String()
}

func (s *Service) unregistered(w http.ResponseWriter, r *http.Request) error {
	u, err := s.Unregistered(r.Context())
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, u)
	return nil
}
