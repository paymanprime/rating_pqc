// Package agent is the extraction agent (Stage 4 plan, "The extraction
// agent"): a worker that sends a converted document's text and the questions
// it was attached to to a model, and passes what comes back through the
// guard (agent/guard) to the signer's queue. The model can never set a
// grade: what passes the guard is a proposal, at most E2, beside the pages.
//
// The worker holds nothing but the document's text and the bank; it has no
// tools, and its only network route is to the model API. The model is
// chosen by a bake-off, so the client speaks the two common wire formats.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Reply is a model's answer.
type Reply struct {
	Text                      string
	InputTokens, OutputTokens int
}

// Model completes one prompt.
type Model interface {
	Name() string
	Complete(ctx context.Context, system, user string) (Reply, error)
}

// API formats.
const (
	Messages = "messages" // POST {model, system, messages, max_tokens}; reply content[].text
	Chat     = "chat"     // POST {model, messages[system, user]}; reply choices[0].message.content
)

// HTTPModel is a hosted model API under zero-data-retention terms.
type HTTPModel struct {
	API       string // Messages or Chat
	URL       string // the endpoint, https
	Model     string
	Key       string
	MaxTokens int // default 8192
	HTTP      *http.Client
}

// MaxReply bounds a model's reply as read.
const MaxReply = 1 << 20

func (m *HTTPModel) Name() string { return m.API + ":" + m.Model }

// Complete sends one request, at temperature 0.
func (m *HTTPModel) Complete(ctx context.Context, system, user string) (Reply, error) {
	if !strings.HasPrefix(m.URL, "https://") {
		return Reply{}, errors.New("agent: the model API must be https")
	}
	max := m.MaxTokens
	if max == 0 {
		max = 8192
	}
	var body any
	switch m.API {
	case Messages:
		body = map[string]any{"model": m.Model, "max_tokens": max, "temperature": 0, "system": system,
			"messages": []any{map[string]any{"role": "user", "content": user}}}
	case Chat:
		body = map[string]any{"model": m.Model, "max_tokens": max, "temperature": 0,
			"response_format": map[string]string{"type": "json_object"},
			"messages":        []any{map[string]any{"role": "system", "content": system}, map[string]any{"role": "user", "content": user}}}
	default:
		return Reply{}, fmt.Errorf("agent: unknown API format %q", m.API)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Reply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.URL, bytes.NewReader(b))
	if err != nil {
		return Reply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.API == Messages {
		req.Header.Set("x-api-key", m.Key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else {
		req.Header.Set("Authorization", "Bearer "+m.Key)
	}
	hc := m.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Reply{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxReply+1))
	if err != nil {
		return Reply{}, err
	}
	if len(raw) > MaxReply {
		return Reply{}, errors.New("agent: the reply is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return Reply{}, fmt.Errorf("agent: model API: HTTP %d", resp.StatusCode)
	}
	var r Reply
	switch m.API {
	case Messages:
		var v struct {
			Content []struct{ Type, Text string } `json:"content"`
			Usage   struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return Reply{}, fmt.Errorf("agent: reply: %w", err)
		}
		for _, c := range v.Content {
			if c.Type == "text" {
				r.Text += c.Text
			}
		}
		r.InputTokens, r.OutputTokens = v.Usage.InputTokens, v.Usage.OutputTokens
	case Chat:
		var v struct {
			Choices []struct {
				Message struct{ Content string } `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return Reply{}, fmt.Errorf("agent: reply: %w", err)
		}
		if len(v.Choices) > 0 {
			r.Text = v.Choices[0].Message.Content
		}
		r.InputTokens, r.OutputTokens = v.Usage.PromptTokens, v.Usage.CompletionTokens
	}
	return r, nil
}

// Bedrock is the third format (Stage 5): a model served by Amazon Bedrock
// through a geographic inference profile, so processing stays within one
// geography (the EU stack's agent). Anthropic models take the Messages
// body with Bedrock's version string; the reply has the Messages shape.
const Bedrock = "bedrock"

// BedrockModel calls InvokeModel through the AWS client of the agent's region.
type BedrockModel struct {
	Profile   string // the inference profile or model ID, such as eu.anthropic.claude-...
	MaxTokens int    // default 8192
	Invoke    func(ctx context.Context, modelID string, body []byte) ([]byte, error)
}

func (m *BedrockModel) Name() string { return Bedrock + ":" + m.Profile }

// Complete sends one request, at temperature 0.
func (m *BedrockModel) Complete(ctx context.Context, system, user string) (Reply, error) {
	if m.Invoke == nil || m.Profile == "" {
		return Reply{}, errors.New("agent: Bedrock model not configured")
	}
	max := m.MaxTokens
	if max == 0 {
		max = 8192
	}
	b, err := json.Marshal(map[string]any{"anthropic_version": "bedrock-2023-05-31", "max_tokens": max, "temperature": 0, "system": system,
		"messages": []any{map[string]any{"role": "user", "content": user}}})
	if err != nil {
		return Reply{}, err
	}
	raw, err := m.Invoke(ctx, m.Profile, b)
	if err != nil {
		return Reply{}, fmt.Errorf("agent: Bedrock: %w", err)
	}
	if len(raw) > MaxReply {
		return Reply{}, errors.New("agent: the reply is too large")
	}
	var v struct {
		Content []struct{ Type, Text string } `json:"content"`
		Usage   struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return Reply{}, fmt.Errorf("agent: reply: %w", err)
	}
	var r Reply
	for _, c := range v.Content {
		if c.Type == "text" {
			r.Text += c.Text
		}
	}
	r.InputTokens, r.OutputTokens = v.Usage.InputTokens, v.Usage.OutputTokens
	return r, nil
}
