package ui

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"strings"

	"github.com/bonjoski/kit/resilience"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func (s *Server) handleStaticIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	s.serveStaticFile(w, "static/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleStaticCSS(w http.ResponseWriter, _ *http.Request) {
	s.serveStaticFile(w, "static/styles.css", "text/css; charset=utf-8")
}

func (s *Server) handleStaticJS(w http.ResponseWriter, _ *http.Request) {
	s.serveStaticFile(w, "static/app.js", "application/javascript; charset=utf-8")
}

func (s *Server) serveStaticFile(w http.ResponseWriter, path, contentType string) {
	data, err := fs.ReadFile(staticFiles, path)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "embedded asset unavailable")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleAPIMeta(w http.ResponseWriter, _ *http.Request) {
	unguardedTotal := 0
	for _, sl := range s.graph.Slices {
		unguardedTotal += sl.UnguardedSinkCount
	}

	resp := metaResponse{
		Version:            s.version,
		RepoName:           s.graph.RepoName,
		InitialMode:        s.initialMode,
		ExplainEnabled:     s.explainEnabled,
		HasDiff:            s.delta != nil,
		SliceCount:         len(s.graph.Slices),
		NodeCount:          len(s.graph.Nodes),
		EdgeCount:          len(s.graph.Edges),
		UnguardedSinkCount: unguardedTotal,
		Warnings:           s.graph.Warnings,
	}
	if s.explainEnabled && s.explainer != nil {
		resp.ExplainProvider = string(s.explainer.DefaultProvider())
		resp.OllamaModel = s.explainer.Model()
	}
	if s.delta != nil {
		resp.BaseRef = s.delta.BaseRef
		resp.BaseCommit = s.delta.BaseCommit
		resp.HeadRef = s.delta.HeadRef
		summaryCopy := s.delta.Summary
		resp.DiffSummary = &summaryCopy
		if len(s.delta.Warnings) > 0 {
			resp.Warnings = s.delta.Warnings
		}
	}
	writeJSONResponse(w, http.StatusOK, resp)
}

func (s *Server) handleAPIGraph(w http.ResponseWriter, r *http.Request) {
	rawTier := strings.TrimSpace(r.URL.Query().Get("trust_tier"))
	if rawTier == "" {
		writeJSONResponse(w, http.StatusOK, s.graph)
		return
	}
	tier, err := graph.ParseTrustTier(rawTier)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	filtered, err := s.graph.FilterByTrustTier(tier)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResponse(w, http.StatusOK, filtered)
}

func (s *Server) handleAPIDiff(w http.ResponseWriter, r *http.Request) {
	if s.delta == nil {
		writeJSONResponse(w, http.StatusOK, map[string]any{"has_diff": false})
		return
	}
	rawTier := strings.TrimSpace(r.URL.Query().Get("trust_tier"))
	if rawTier == "" {
		writeJSONResponse(w, http.StatusOK, s.delta)
		return
	}
	tier, err := graph.ParseTrustTier(rawTier)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	filtered, err := s.delta.FilterByTrustTier(tier)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResponse(w, http.StatusOK, filtered)
}

func (s *Server) handleAPISlice(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing slice id")
		return
	}
	sl, ok := s.sliceByID[id]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "feature slice not found")
		return
	}
	writeJSONResponse(w, http.StatusOK, sl)
}

func (s *Server) handleAPIBlastRadius(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing node id")
		return
	}
	br, ok := s.graph.LookupReverseBlastRadius(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	writeJSONResponse(w, http.StatusOK, br)
}

func (s *Server) handleAPIExplain(w http.ResponseWriter, r *http.Request) {
	if !s.explainEnabled || s.explainer == nil {
		writeJSONError(w, http.StatusForbidden, "explain mode disabled; restart shadesmar serve with --explain")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing node id")
		return
	}
	provider := explain.Provider(strings.TrimSpace(r.URL.Query().Get("provider")))
	if provider != "" && !provider.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid provider (allowed: auto, ollama, mcp)")
		return
	}

	if _, ok := s.graph.LookupReverseBlastRadius(id); !ok {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}

	exp, err := s.explainer.Explain(r.Context(), explain.Request{
		Graph:    s.graph,
		NodeID:   id,
		SliceID:  strings.TrimSpace(r.URL.Query().Get("slice")),
		RepoPath: s.repoPath,
		Provider: provider,
	})
	if err != nil {
		if errors.Is(err, explain.ErrNonLoopbackOllama) || errors.Is(err, explain.ErrRedirectBlocked) {
			writeJSONError(w, http.StatusForbidden, explain.SanitizeText(err.Error(), 256))
			return
		}
		if errors.Is(err, resilience.ErrCircuitOpen) {
			writeJSONError(w, http.StatusServiceUnavailable, explain.SanitizeText(err.Error(), 256))
			return
		}
		writeJSONError(w, http.StatusBadGateway, explain.SanitizeText(err.Error(), 256))
		return
	}
	writeJSONResponse(w, http.StatusOK, exp)
}

type explainSubmitRequest struct {
	Ticket   string          `json:"ticket"`
	Response json.RawMessage `json:"response"`
}

func (s *Server) handleAPIExplainSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.explainEnabled || s.explainer == nil {
		writeJSONError(w, http.StatusForbidden, "explain mode disabled; restart shadesmar serve with --explain")
		return
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, ctErr := mime.ParseMediaType(ct)
	if ctErr != nil || mediaType != "application/json" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, explain.MaxSubmitBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req explainSubmitRequest
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "trailing JSON payload rejected")
		return
	}

	exp, err := s.explainer.Submit(r.Context(), req.Ticket, req.Response)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, explain.SanitizeText(err.Error(), 256))
		return
	}
	writeJSONResponse(w, http.StatusOK, exp)
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSONResponse(w, status, map[string]string{"error": msg})
}
