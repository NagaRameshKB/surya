package a2agw

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
)

// CardConfig describes the served agent.
type CardConfig struct {
	Name, Description, Version string
	URL                        string // base URL of the A2A HTTP+JSON interface
	Organization, OrgURL       string
	OIDCIssuer                 string
	Skills                     []Skill
}

// Skill is one advertised capability.
type Skill struct {
	ID, Name, Description string
	Tags                  []string
}

// BuildCard returns the signed A2A v1.0 Agent Card as JSON.
func BuildCard(c CardConfig, kid string, priv ed25519.PrivateKey) ([]byte, error) {
	skills := make([]any, 0, len(c.Skills))
	for _, s := range c.Skills {
		tags := s.Tags
		if tags == nil {
			tags = []string{}
		}
		skills = append(skills, map[string]any{"id": s.ID, "name": s.Name, "description": s.Description, "tags": tags})
	}
	card := map[string]any{
		"name": c.Name, "description": c.Description, "version": c.Version,
		"supportedInterfaces": []any{map[string]any{"url": c.URL, "protocolBinding": "HTTP+JSON", "protocolVersion": Version}},
		"provider":            map[string]any{"organization": c.Organization, "url": c.OrgURL},
		"capabilities":        map[string]any{"streaming": false, "pushNotifications": false},
		"securitySchemes": map[string]any{"oidc": map[string]any{"openIdConnectSecurityScheme": map[string]any{
			"openIdConnectUrl": strings.TrimSuffix(c.OIDCIssuer, "/") + "/.well-known/openid-configuration",
		}}},
		"securityRequirements": []any{map[string]any{"schemes": map[string]any{"oidc": map[string]any{"list": []any{}}}}},
		"defaultInputModes":    []string{"text/plain"},
		"defaultOutputModes":   []string{"text/plain"},
		"skills":               skills,
	}
	// Round-trip through JSON so the signed form is exactly the served form's data model.
	raw, err := json.Marshal(card)
	if err != nil {
		return nil, err
	}
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	signed, err := SignCard(generic, kid, priv)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signed)
}
