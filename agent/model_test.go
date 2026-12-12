package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPModel(t *testing.T) {
	var got map[string]any
	var hdr http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got) //nolint:errcheck
		hdr = r.Header
		if r.URL.Path == "/v1/messages" {
			w.Write([]byte(`{"content":[{"type":"text","text":"{\"items\":"},{"type":"text","text":"[]}"}],"usage":{"input_tokens":12,"output_tokens":3}}`)) //nolint:errcheck
		} else {
			w.Write([]byte(`{"choices":[{"message":{"content":"{\"items\":[]}"}}],"usage":{"prompt_tokens":11,"completion_tokens":4}}`)) //nolint:errcheck
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	m := &HTTPModel{API: Messages, URL: srv.URL + "/v1/messages", Model: "m1", Key: "k1", HTTP: srv.Client()}
	r, err := m.Complete(ctx, "SYS", "USER")
	if err != nil || r.Text != `{"items":[]}` || r.InputTokens != 12 || r.OutputTokens != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	if got["system"] != "SYS" || got["model"] != "m1" || got["temperature"] != 0.0 || hdr.Get("x-api-key") != "k1" || hdr.Get("Authorization") != "" {
		t.Errorf("messages request: %v %v", got, hdr)
	}
	m = &HTTPModel{API: Chat, URL: srv.URL + "/v1/chat/completions", Model: "m2", Key: "k2", HTTP: srv.Client()}
	r, err = m.Complete(ctx, "SYS", "USER")
	if err != nil || r.Text != `{"items":[]}` || r.InputTokens != 11 {
		t.Fatalf("%+v %v", r, err)
	}
	msgs, _ := got["messages"].([]any)
	if len(msgs) != 2 || hdr.Get("Authorization") != "Bearer k2" || hdr.Get("x-api-key") != "" {
		t.Errorf("chat request: %v %v", got, hdr)
	}
	if _, err := (&HTTPModel{API: Chat, URL: "http://model.example/v1"}).Complete(ctx, "", ""); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain HTTP: %v", err)
	}
	big := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat(" ", MaxReply+10))) //nolint:errcheck
	}))
	defer big.Close()
	if _, err := (&HTTPModel{API: Chat, URL: big.URL, HTTP: big.Client()}).Complete(ctx, "", ""); err == nil {
		t.Error("an oversized reply was read")
	}
}

func TestBedrockModel(t *testing.T) {
	var got map[string]any
	var id string
	m := &BedrockModel{Profile: "eu.anthropic.claude-test-v1:0", Invoke: func(_ context.Context, modelID string, body []byte) ([]byte, error) {
		id = modelID
		_ = json.Unmarshal(body, &got)
		return []byte(`{"content":[{"type":"text","text":"{\"answers\": []}"}],"usage":{"input_tokens":12,"output_tokens":5}}`), nil
	}}
	r, err := m.Complete(context.Background(), "sys", "doc")
	if err != nil || r.Text != `{"answers": []}` || r.InputTokens != 12 || id != "eu.anthropic.claude-test-v1:0" {
		t.Fatalf("%+v %v %s", r, err, id)
	}
	if got["anthropic_version"] != "bedrock-2023-05-31" || got["system"] != "sys" || got["temperature"] != float64(0) {
		t.Errorf("body %v", got)
	}
	if m.Name() != "bedrock:eu.anthropic.claude-test-v1:0" {
		t.Error(m.Name())
	}
}
