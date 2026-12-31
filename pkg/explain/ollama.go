package explain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"

	"github.com/bonjoski/kit/safehttp"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

type ollamaGenerateRequest struct {
	Model   string         `json:"model"`
	System  string         `json:"system"`
	Prompt  string         `json:"prompt"`
	Stream  bool           `json:"stream"`
	Format  string         `json:"format,omitempty"`
	Options map[string]any `json:"options,omitempty"`
}

type ollamaGenerateResponse struct {
	Model    string `json:"model"`
	Response string `json:"response"`
	Error    string `json:"error,omitempty"`
}

func (s *Service) callOllama(ctx context.Context, bundle PromptBundle) (*Explanation, error) {
	// Re-validate OllamaHost immediately before issuing request to maintain fail-closed invariant.
	baseURL, err := ValidateOllamaHost(s.ollamaHost)
	if err != nil {
		return nil, err
	}

	reqBody := ollamaGenerateRequest{
		Model:  s.model,
		System: bundle.SystemPrompt,
		Prompt: bundle.UserPrompt,
		Stream: false,
		Format: "json",
		Options: map[string]any{
			"temperature": 0.1,
			"num_predict": 512,
		},
	}
	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("encode ollama request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/generate", bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build ollama request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	rawBody, err := safehttp.ReadBounded(resp.Body, MaxResponseBytes)
	if err != nil {
		if errors.Is(err, safehttp.ErrBodyTooLarge) {
			return nil, fmt.Errorf("ollama response exceeded %d bytes", MaxResponseBytes)
		}
		return nil, fmt.Errorf("read ollama response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ollama returned HTTP %d: %s", resp.StatusCode, SanitizeText(string(rawBody), 256))
	}

	var genResp ollamaGenerateResponse
	if decErr := json.Unmarshal(rawBody, &genResp); decErr != nil {
		return nil, fmt.Errorf("decode ollama JSON envelope: %w", decErr)
	}
	if genResp.Error != "" {
		return nil, fmt.Errorf("ollama error: %s", SanitizeText(genResp.Error, 256))
	}

	parsed, warn, err := parseEvalResponse(json.RawMessage(genResp.Response))
	if err != nil {
		// If Ollama returned plain prose despite format=json, preserve it safely as Summary.
		plain := SanitizeText(genResp.Response, 4096)
		if plain == "" {
			return nil, fmt.Errorf("empty response from loopback Ollama")
		}
		parsed = evalPayload{Summary: plain}
		warn = "ollama returned non-JSON prose; normalized into summary"
	}

	modelUsed := SanitizeText(genResp.Model, 128)
	if modelUsed == "" {
		modelUsed = s.model
	}

	var warnings []string
	warnings = append(warnings, bundle.Warnings...)
	if warn != "" {
		warnings = append(warnings, warn)
	}

	return &Explanation{
		SchemaVersion:       SchemaVersion,
		Status:              StatusSynthesized,
		Provider:            "ollama",
		Model:               modelUsed,
		NodeID:              bundle.NodeID,
		NodeName:            bundle.NodeName,
		Layer:               bundle.Layer,
		PromptSHA256:        bundle.PromptSHA256,
		UntrustedFenced:     true,
		Summary:             parsed.Summary,
		SecurityPosture:     parsed.SecurityPosture,
		TrustBoundaryNotes:  parsed.TrustBoundaryNotes,
		RecommendedControls: parsed.RecommendedControls,
		Warnings:            warnings,
	}, nil
}

func parseEvalResponse(raw json.RawMessage) (evalPayload, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return evalPayload{}, "", fmt.Errorf("empty evaluation JSON")
	}
	if len(trimmed) > MaxSubmitBytes {
		return evalPayload{}, "", fmt.Errorf("evaluation JSON exceeded %d bytes", MaxSubmitBytes)
	}

	// Support callers passing a JSON-encoded string containing JSON.
	if trimmed[0] == '"' {
		var inner string
		if err := json.Unmarshal(trimmed, &inner); err != nil {
			return evalPayload{}, "", fmt.Errorf("decode string evaluation payload: %w", err)
		}
		trimmed = bytes.TrimSpace([]byte(inner))
	}

	trimmed = stripMarkdownCodeFence(trimmed)

	var out evalPayload
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var warn string
	if err := dec.Decode(&out); err != nil {
		// Retry without DisallowUnknownFields if extra benign keys were included by LLM,
		// while still requiring valid single-object JSON structure.
		var fallback evalPayload
		if err2 := json.Unmarshal(trimmed, &fallback); err2 != nil {
			return evalPayload{}, "", fmt.Errorf("invalid evaluation JSON: %w", err)
		}
		out = fallback
		warn = "ignored extra fields in evaluation JSON"
	} else {
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return evalPayload{}, "", fmt.Errorf("trailing tokens in evaluation JSON")
		}
	}

	out.Summary = SanitizeText(out.Summary, 4096)
	if out.Summary == "" {
		return evalPayload{}, "", fmt.Errorf("evaluation JSON missing non-empty summary")
	}
	out.SecurityPosture = normalizePosture(out.SecurityPosture)
	out.TrustBoundaryNotes = sanitizeList(out.TrustBoundaryNotes, 12, 512)
	out.RecommendedControls = sanitizeList(out.RecommendedControls, 12, 256)
	return out, warn, nil
}

func stripMarkdownCodeFence(b []byte) []byte {
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, "```") {
		return b
	}
	lines := strings.Split(s, "\n")
	if len(lines) < 3 {
		return b
	}
	if strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
		return []byte(strings.TrimSpace(strings.Join(lines[1:len(lines)-1], "\n")))
	}
	return b
}

func normalizePosture(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "guarded":
		return "guarded"
	case "review":
		return "review"
	case "unguarded":
		return "unguarded"
	default:
		return SanitizeText(raw, 64)
	}
}

func sanitizeList(in []string, maxItems, maxItemBytes int) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(in), maxItems))
	for _, item := range in {
		if len(out) >= maxItems {
			break
		}
		cleaned := SanitizeText(item, maxItemBytes)
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func findNode(g *graph.ArchGraph, id string) (graph.Node, bool) {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	for _, sl := range g.Slices {
		if sl.Entrypoint.ID == id {
			return sl.Entrypoint, true
		}
		for _, n := range sl.Nodes {
			if n.ID == id {
				return n, true
			}
		}
	}
	return graph.Node{}, false
}

func isOllamaReachabilityError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNonLoopbackOllama) || errors.Is(err, ErrRedirectBlocked) {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial"
	}
	return false
}
