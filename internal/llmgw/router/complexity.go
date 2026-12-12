package router

import "strings"

var reasoningCues = []string{
	"step by step", "prove", "analy", "architect", "design", "trade-off", "tradeoff",
	"root cause", "optimi", "plan ", "compare", "derive", "refactor", "threat model",
}

var codeCues = []string{"```", "func ", "def ", "class ", "select ", "#include", "=>", "stack trace"}

// Complexity scores a request in [0, 1] from its size, conversation depth, code content and
// reasoning cues. It is deliberately cheap and deterministic: it runs on every request and
// its result is recorded in the audit event.
func Complexity(text string, turns int, estTokens int64) float64 {
	lower := strings.ToLower(text)
	score := 0.35 * minf(float64(estTokens)/4000, 1)
	score += 0.10 * minf(float64(turns)/10, 1)
	for _, c := range codeCues {
		if strings.Contains(lower, c) {
			score += 0.2
			break
		}
	}
	cues := 0
	for _, c := range reasoningCues {
		if strings.Contains(lower, c) {
			cues++
		}
	}
	score += 0.12 * minf(float64(cues), 3)
	return minf(score, 1)
}

func minf(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
