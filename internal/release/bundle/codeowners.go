package bundle

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// rule is one CODEOWNERS line: a gitignore-style pattern and its owners (none = unowned).
type rule struct {
	re     *regexp.Regexp
	owners []string
}

// parseCodeOwners reads GitHub CODEOWNERS syntax: "#" comments, one pattern per line followed
// by @user, @org/team or email owners. Negation and character ranges are not supported by
// GitHub and are rejected here.
func parseCodeOwners(raw []byte) ([]rule, error) {
	var rules []rule
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if strings.HasPrefix(f[0], "!") || strings.ContainsAny(f[0], "[]\\") {
			return nil, fmt.Errorf("%w: CODEOWNERS line %d: unsupported pattern %q", ErrInvalid, n, f[0])
		}
		for _, o := range f[1:] {
			if !strings.Contains(o, "@") {
				return nil, fmt.Errorf("%w: CODEOWNERS line %d: bad owner %q", ErrInvalid, n, o)
			}
		}
		rules = append(rules, rule{re: patternRE(f[0]), owners: f[1:]})
	}
	return rules, sc.Err()
}

// patternRE converts a CODEOWNERS pattern to a regexp over repository-relative paths.
func patternRE(p string) *regexp.Regexp {
	anchored := strings.HasPrefix(p, "/") || strings.Contains(strings.TrimSuffix(p, "/"), "/")
	dir := strings.HasSuffix(p, "/")
	p = strings.Trim(p, "/")
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**/"):
			b.WriteString(`(?:.*/)?`)
			i += 2
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(`.*`)
			i++
		case p[i] == '*':
			b.WriteString(`[^/]*`)
		case p[i] == '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	prefix := `^(?:.*/)?`
	if anchored {
		prefix = `^`
	}
	suffix := `(?:/.*)?$` // a pattern naming a directory covers everything below it
	if dir {
		suffix = `/.*$`
	}
	return regexp.MustCompile(prefix + b.String() + suffix)
}

// owned reports whether the last matching rule for path assigns at least one owner.
func owned(rules []rule, path string) bool {
	var hit *rule
	for i := range rules {
		if rules[i].re.MatchString(path) {
			hit = &rules[i]
		}
	}
	return hit != nil && len(hit.owners) > 0
}
