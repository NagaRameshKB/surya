package github

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/coreos/go-oidc/v3/oidc"
)

// DefaultIssuer is the GitHub.com Actions OIDC issuer. GitHub Enterprise Server uses
// https://<host>/_services/token; air-gapped installs point Issuer there.
const DefaultIssuer = "https://token.actions.githubusercontent.com"

// ErrToken wraps every Actions token failure.
var ErrToken = errors.New("github: actions token rejected")

// Claims are the Actions OIDC claims a release depends on.
type Claims struct {
	Repository     string `json:"repository"`
	RepositoryID   string `json:"repository_id"`
	Ref            string `json:"ref"`
	RefType        string `json:"ref_type"`
	RefProtected   any    `json:"ref_protected"` // "true" (string) on GitHub; bool accepted
	SHA            string `json:"sha"`
	EventName      string `json:"event_name"`
	WorkflowRef    string `json:"workflow_ref"`
	JobWorkflowRef string `json:"job_workflow_ref"`
	RunID          string `json:"run_id"`
	Subject        string `json:"sub"`
}

// Binding is what a repository binding pins.
type Binding struct {
	RepositoryID int64
	Repository   string
	Branch       string
	Workflow     string // .github/workflows/release.yaml
}

// Verifier validates Actions OIDC tokens for one issuer and audience (RS256 only).
type Verifier struct{ v *oidc.IDTokenVerifier }

// NewVerifier discovers the issuer's keys.
func NewVerifier(ctx context.Context, issuer, audience string) (*Verifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("github: issuer and audience are required")
	}
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("github: discovery: %w", err)
	}
	return &Verifier{v: p.Verifier(&oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256}})}, nil
}

// Verify checks signature, issuer, audience and expiry, and returns the claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (Claims, error) {
	tok, err := v.v.Verify(ctx, raw)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrToken, err)
	}
	var c Claims
	if err := tok.Claims(&c); err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %v", ErrToken, err)
	}
	return c, nil
}

// Check binds a verified token to a binding and a commit: the job must be the pinned release
// workflow, running for a push to the protected bound branch at exactly that commit.
func (c Claims) Check(b Binding, commit string) error {
	ref := "refs/heads/" + b.Branch
	protected := c.RefProtected == true || c.RefProtected == "true"
	wf := b.Repository + "/" + b.Workflow + "@" + ref
	id, _ := strconv.ParseInt(c.RepositoryID, 10, 64)
	jobWF := c.JobWorkflowRef
	if jobWF == "" {
		jobWF = c.WorkflowRef
	}
	switch {
	case id != b.RepositoryID || id == 0:
		return fmt.Errorf("%w: repository_id %q is not bound", ErrToken, c.RepositoryID)
	case c.Ref != ref || (c.RefType != "" && c.RefType != "branch"):
		return fmt.Errorf("%w: ref %q is not the bound branch", ErrToken, c.Ref)
	case !protected:
		return fmt.Errorf("%w: ref %q is not protected", ErrToken, c.Ref)
	case c.EventName != "push":
		return fmt.Errorf("%w: event %q is not a push", ErrToken, c.EventName)
	case jobWF != wf:
		return fmt.Errorf("%w: workflow %q is not the pinned release workflow", ErrToken, jobWF)
	case c.SHA != commit:
		return fmt.Errorf("%w: token is for commit %q, bundle is for %q", ErrToken, c.SHA, commit)
	}
	return nil
}
