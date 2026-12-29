package runs

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// How a client run was launched (docs/design/agent-registration.md, section 9).
const (
	LaunchPerson  = "person"  // someone started it; their launch token proves who
	LaunchService = "service" // a schedule or an event, with no person behind it
)

// LaunchedByHeader carries the launcher's launch token: proof of who they are, and no login
// (docs/design/launch-proof.md). Only its subject is kept.
const LaunchedByHeader = "X-Surya-Launched-By"

// What an agent's developer needs to know about a refused launch; neither error repeats the token.
var (
	errNoLaunchAudience = fmt.Errorf("%w: launch %q needs oidc.launch_audience in the configuration of surya-agentgw",
		ErrUnavailable, LaunchPerson)
	errLaunchToken = fmt.Errorf("%w: the launcher's token is not valid: it must be issued for oidc.launch_audience "+
		"and for no other audience of SURYA", ErrForbidden)
)

// Launch is what a client says about why a run starts: who started it, and the ticket if it is
// one case of an evaluation. Goal is what it is to do, for the sentinel: untrusted text.
type Launch struct{ Mode, Token, Ticket, Goal string }

// maxGoal bounds a stated goal, in bytes.
const maxGoal = 16 << 10

// Watcher follows the runs of external agents (internal/sentinel/supervise).
type Watcher interface {
	Started(ctx context.Context, a authz.Agent, goal string) error
	Finished(ctx context.Context, agent, runID, state string)
}

// mark tells the sentinel what a model's answer in the run in ctx looks like; it counts at the
// run's next tool call. Only the names of the detectors are kept, not the text. A run that is not
// supervised has no flow, so nothing happens.
func (s *Store) mark(ctx context.Context, marks []string) error {
	if len(marks) == 0 {
		return nil
	}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE surya.agent_run_flows SET updated_at = clock_timestamp(),
			marks = ARRAY(SELECT DISTINCT unnest(marks || $2::text[])) WHERE run_id = $1`, tenancy.RunFrom(ctx), marks)
		return err
	})
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}

// launcher returns the subject of the person who launched a run of the caller p, or "" for a
// service run. Where stated is set the client must say which of the two it is. The launcher is
// refused unless the token is a person's, of the same tenant and environment as the caller.
func (s *Store) launcher(ctx context.Context, p tenancy.Principal, l Launch, stated bool) (string, error) {
	switch {
	case l.Mode == LaunchService && l.Token == "", l.Mode == "" && l.Token == "" && !stated:
		return "", nil
	case l.Mode != LaunchPerson || l.Token == "":
		return "", fmt.Errorf("%w: launch is %q with the launcher's token in %s, or %q without one",
			ErrBadRequest, LaunchPerson, LaunchedByHeader, LaunchService)
	case s.Verify == nil:
		return "", errNoLaunchAudience
	}
	by, err := s.Verify(ctx, l.Token)
	switch {
	case err != nil:
		return "", errLaunchToken
	case by.TenantID != p.TenantID || by.EnvironmentID != p.EnvironmentID:
		return "", fmt.Errorf("%w: the launcher belongs to another tenant or environment", ErrForbidden)
	case by.Subject == p.Subject || by.HasRole(roleAgentClient):
		return "", fmt.Errorf("%w: the launcher is an agent, not a person", ErrForbidden)
	}
	return by.Subject, nil
}

// roleAgentClient is the role of an external agent's login.
const roleAgentClient = "agent_client"
