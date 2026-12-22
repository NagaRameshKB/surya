package gwconfig

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw"
)

func TestProviderOptionsReachTheAdapters(t *testing.T) {
	c, err := Load("../../../deploy/gateway/gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := mutate(t, "upstream_model: Qwen/Qwen3-32B",
		"upstream_model: gpt\n    max_tokens_field: max_completion_tokens\n    effort: none\n    tool_call_signatures: true"); err != nil {
		t.Fatalf("OpenAI options refused: %v", err)
	}
	cfg := testConfig("http://127.0.0.1:1")
	cfg.Models = append(cfg.Models, c.Models[3:]...) // the shipped Claude models
	cfg.Models[0].MaxTokensField, cfg.Models[0].Effort, cfg.Models[0].ToolCallSignatures = "max_completion_tokens", "none", true
	g, err := BuildGateway(context.Background(), cfg, Deps{
		DB: noDB{}, Getenv: env(map[string]string{"ANTHROPIC_API_KEY": "k"}), Halt: openHalt{}, Gov: openGov{},
	})
	if err != nil {
		t.Fatal(err)
	}
	oa := g.Models["local"].Provider.(*llmgw.OpenAICompat)
	if !oa.MaxCompletionTokens || oa.Effort != "none" || !oa.Signatures {
		t.Fatalf("openai_compatible options lost: %+v", oa)
	}
	for name, always := range map[string]bool{"claude": false, "claude-sonnet": true, "claude-opus": true} {
		e := g.Models[name]
		if e.Provider.(*llmgw.Anthropic).ThinkingAlways != always || e.NoForcedTool != always {
			t.Errorf("%s: thinking always = %v, want %v", name, e.NoForcedTool, always)
		}
	}
}
