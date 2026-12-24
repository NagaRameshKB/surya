package runs

import (
	"context"
	"fmt"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// How a client run was launched (docs/design/agent-registration.md, section 9).
const (
	LaunchPerson  = "person"  // someone started it; their access token proves who
	LaunchService = "service" // a schedule or an event, with no person behind it
)

// LaunchedByHeader carries the launcher's own access token. Only its subject is kept.
const LaunchedByHeader = "X-Surya-Launched-By"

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
		return "", fmt.Errorf("%w: launchers cannot be verified", ErrUnavailable)
	}
	by, err := s.Verify(ctx, l.Token)
	switch {
	case err != nil:
		return "", fmt.Errorf("%w: the launcher's token is not valid", ErrForbidden)
	case by.TenantID != p.TenantID || by.EnvironmentID != p.EnvironmentID:
		return "", fmt.Errorf("%w: the launcher belongs to another tenant or environment", ErrForbidden)
	case by.Subject == p.Subject || by.HasRole(roleAgentClient):
		return "", fmt.Errorf("%w: the launcher is an agent, not a person", ErrForbidden)
	}
	return by.Subject, nil
}

// roleAgentClient is the role of an external agent's login.
const roleAgentClient = "agent_client"
