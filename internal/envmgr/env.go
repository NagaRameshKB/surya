package envmgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/NagaRameshKB/surya/contracts"
)

// MaxEnvironments bounds the environments of one tenant.
const MaxEnvironments = 16

// Errors.
var (
	ErrInvalid   = errors.New("envmgr: invalid environment")
	ErrNotFound  = errors.New("envmgr: environment not found")
	ErrForbidden = errors.New("envmgr: not permitted")
)

// Env is one environment's configuration.
type Env struct {
	ID                       string   `json:"id"`
	Name                     string   `json:"name"`
	Kind                     string   `json:"environment_kind"`
	RequiresApprovalForWrite bool     `json:"requires_approval_for_write"`
	PolicyProfile            string   `json:"policy_profile"`
	SecretBackend            string   `json:"secret_backend"`
	Endpoints                []string `json:"mcp_endpoints"`
	MonthlyBudget            int64    `json:"monthly_limit_micro_usd"`
	PerRunBudget             int64    `json:"per_run_limit_micro_usd"`
	PromoteFrom              string   `json:"promote_from,omitempty"` // source environment name
	PromoteFromID            string   `json:"-"`
	EvalRequired             bool     `json:"eval_required"`
	ApprovalsRequired        int      `json:"approvals_required"`
	RedteamMinDetection      float64  `json:"redteam_min_detection"`
	AgentRegistration        string   `json:"agent_registration"` // report | required
}

// document is environment.v1.
type document struct {
	Name          string   `json:"name"`
	Kind          string   `json:"environment_kind"`
	PolicyProfile string   `json:"policy_profile"`
	SecretBackend string   `json:"secret_backend"`
	Endpoints     []string `json:"mcp_endpoints"`
	Budget        *struct {
		Monthly *int64 `json:"monthly_limit_micro_usd"`
		PerRun  int64  `json:"per_run_limit_micro_usd"`
	} `json:"budget"`
	AgentRegistration string `json:"agent_registration"`
	RequiresApproval  *bool  `json:"requires_approval_for_write"`
	PromoteFrom       string `json:"promote_from"`
	Gate              *struct {
		EvalRequired        bool     `json:"eval_required"`
		ApprovalsRequired   int      `json:"approvals_required"`
		RedteamMinDetection *float64 `json:"redteam_min_detection"`
	} `json:"gate"`
}

// Parse validates an environment.v1 document (JSON) and returns the configuration it
// describes. setBudget reports whether the document carries a monthly limit.
func Parse(raw []byte) (e Env, setBudget bool, err error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return Env{}, false, fmt.Errorf("%w: not JSON", ErrInvalid)
	}
	if err := contracts.Validate(contracts.SchemaEnvironment, v); err != nil {
		return Env{}, false, fmt.Errorf("%w: document does not match environment.v1", ErrInvalid)
	}
	var d document
	_ = json.Unmarshal(raw, &d)
	e = Env{
		Name: d.Name, Kind: d.Kind, PolicyProfile: orDefault(d.PolicyProfile), RequiresApprovalForWrite: true,
		SecretBackend: orDefault(d.SecretBackend), Endpoints: d.Endpoints, PromoteFrom: d.PromoteFrom,
		RedteamMinDetection: 1, AgentRegistration: d.AgentRegistration,
	}
	if e.Endpoints == nil {
		e.Endpoints = []string{}
	}
	if d.RequiresApproval != nil {
		e.RequiresApprovalForWrite = *d.RequiresApproval
	}
	if b := d.Budget; b != nil {
		e.PerRunBudget = b.PerRun
		if b.Monthly != nil {
			e.MonthlyBudget, setBudget = *b.Monthly, true
		}
	}
	if g := d.Gate; g != nil {
		e.EvalRequired, e.ApprovalsRequired = g.EvalRequired, g.ApprovalsRequired
		if g.RedteamMinDetection != nil {
			e.RedteamMinDetection = *g.RedteamMinDetection
		}
	}
	return e, setBudget, e.check()
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

// check enforces what the schema cannot express.
func (e Env) check() error {
	if e.PromoteFrom == e.Name {
		return fmt.Errorf("%w: an environment cannot promote from itself", ErrInvalid)
	}
	if e.Kind == "prod" && !e.RequiresApprovalForWrite {
		return fmt.Errorf("%w: prod requires approval for writes", ErrInvalid)
	}
	for _, s := range []string{e.PolicyProfile, e.SecretBackend} {
		if !nameRE.MatchString(s) {
			return fmt.Errorf("%w: profile and backend names are [a-z0-9-], at most 32", ErrInvalid)
		}
	}
	for _, ep := range e.Endpoints {
		u, err := url.Parse(ep)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" ||
			u.Fragment != "" || strings.Contains(u.Host, "*") {
			return fmt.Errorf("%w: endpoint %q must be an https URL without credentials, query or wildcard", ErrInvalid, ep)
		}
	}
	return nil
}

// Allows reports whether the tool server URL is inside one of the endpoints: equal to an
// entry, or below it at a path boundary. An empty allowlist allows nothing.
func (e Env) Allows(server string) bool { return allows(e.Endpoints, server) }

func allows(endpoints []string, server string) bool {
	for _, ep := range endpoints {
		base := strings.TrimSuffix(ep, "/")
		if server == ep || server == base || strings.HasPrefix(server, base+"/") {
			return true
		}
	}
	return false
}
