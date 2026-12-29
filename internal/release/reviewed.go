package release

// agentsReviewed is one security reviewer's approval of a promotion and the agents that waited for
// a review at that moment. It covers no other agent: a review of one agent says nothing about
// another whose own review runs out before the promotion is carried out.
type agentsReviewed struct {
	Reviewer string   `json:"reviewer"`
	Agents   []string `json:"agents"`
}

// reviewerOf is who reviewed agent for this promotion last, or "".
func (pr *Promotion) reviewerOf(agent string) string {
	by := ""
	for _, r := range pr.reviews {
		for _, a := range r.Agents {
			if a == agent {
				by = r.Reviewer
			}
		}
	}
	return by
}

// unreviewed are the agents that still wait for their review.
func (pr *Promotion) unreviewed() []string {
	var out []string
	for _, a := range pr.ReviewAgents {
		if pr.reviewerOf(a) == "" {
			out = append(out, a)
		}
	}
	return out
}

// reviewer is the last security reviewer, or "" while an agent still waits for a review.
func (pr *Promotion) reviewer() string {
	if len(pr.reviews) == 0 || len(pr.unreviewed()) > 0 {
		return ""
	}
	return pr.reviews[len(pr.reviews)-1].Reviewer
}
