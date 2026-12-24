package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Vasant18/wayne/llm"
	"github.com/Vasant18/wayne/llm/anthropic"
	"github.com/Vasant18/wayne/llm/openai"
	"github.com/Vasant18/wayne/llm/scripted"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// newModel builds the model a spec names. Keys come only from INQUEST_ANTHROPIC_KEY
// and INQUEST_OPENAI_KEY, never from the environment variables other tools read,
// and the public API URLs are used unless INQUEST_OPENAI_BASE says otherwise
// (Ollama serves the same API; its address is INQUEST_OLLAMA_URL).
func newModel(spec string, env Env) (llm.Model, error) {
	switch {
	case spec == "":
		return nil, fmt.Errorf("-model is needed: anthropic, openai, ollama or scripted:FILE")
	case strings.HasPrefix(spec, "scripted:"):
		return scriptedModel(strings.TrimPrefix(spec, "scripted:"))
	case spec == "anthropic":
		key := env("INQUEST_ANTHROPIC_KEY")
		if key == "" {
			return nil, fmt.Errorf("INQUEST_ANTHROPIC_KEY is not set")
		}
		return anthropic.New(anthropic.Config{Model: env("INQUEST_MODEL"), Options: []option.RequestOption{option.WithAPIKey(key)}}), nil
	case spec == "openai":
		key := env("INQUEST_OPENAI_KEY")
		if key == "" {
			return nil, fmt.Errorf("INQUEST_OPENAI_KEY is not set")
		}
		m := env("INQUEST_MODEL")
		if m == "" {
			return nil, fmt.Errorf("INQUEST_MODEL names the OpenAI model to use")
		}
		return openai.New(openai.Config{Model: m, APIKey: key, BaseURL: env("INQUEST_OPENAI_BASE"), HTTPClient: &http.Client{Timeout: 5 * time.Minute}}), nil
	case spec == "ollama":
		base, m := env("INQUEST_OLLAMA_URL"), env("INQUEST_MODEL")
		if base == "" || m == "" {
			return nil, fmt.Errorf("INQUEST_OLLAMA_URL (such as http://localhost:11434/v1) and INQUEST_MODEL are needed")
		}
		return openai.New(openai.Config{Model: m, BaseURL: base, HTTPClient: &http.Client{Timeout: 10 * time.Minute}}), nil
	}
	return nil, fmt.Errorf("no model %q: anthropic, openai, ollama or scripted:FILE", spec)
}

type scriptTurn struct {
	Say  string `json:"say,omitempty"`
	Call []struct {
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"call,omitempty"`
}

// scriptedModel replays a JSON file of turns: {"say": "..."} or {"call": [{"id","name","input"}]}.
func scriptedModel(path string) (llm.Model, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ts []scriptTurn
	if err := json.Unmarshal(b, &ts); err != nil {
		return nil, fmt.Errorf("%s is not a JSON array of turns: %w", path, err)
	}
	var turns []scripted.Turn
	for i, t := range ts {
		switch {
		case t.Say != "" && len(t.Call) == 0:
			turns = append(turns, scripted.Say(t.Say))
		case len(t.Call) > 0 && t.Say == "":
			var blocks []llm.Block
			for _, c := range t.Call {
				if len(c.Input) == 0 {
					c.Input = json.RawMessage("{}")
				}
				blocks = append(blocks, llm.Block{Kind: llm.KindToolUse, ToolUseID: c.ID, ToolName: c.Name, Input: c.Input})
			}
			turns = append(turns, scripted.Call(blocks...))
		default:
			return nil, fmt.Errorf("%s turn %d has either \"say\" or \"call\"", path, i+1)
		}
	}
	return scripted.New(turns...), nil
}
