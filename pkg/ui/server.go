package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/graph"
	"github.com/bonjoski/shadesmar/pkg/version"
)

//go:embed static/index.html static/styles.css static/app.js
var staticFiles embed.FS

// Mode identifies the active top-bar lens mode in the Shadesmar UI.
type Mode string

const (
	ModeArchitecture Mode = "architecture"
	ModeSecurity     Mode = "security"
	ModeDiff         Mode = "diff"
)

// Valid reports whether m is a supported UI mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeArchitecture, ModeSecurity, ModeDiff:
		return true
	default:
		return false
	}
}

const (
	cspHeader = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)

// Config configures the hardened loopback Shadesmar Web UI server.
type Config struct {
	Graph          *graph.ArchGraph
	Delta          *diff.DeltaGraph
	InitialMode    string
	ExplainEnabled bool
	Explainer      *explain.Service
	RepoPath       string
	Version        string
}

type metaResponse struct {
	Version            string            `json:"version"`
	RepoName           string            `json:"repo_name"`
	InitialMode        Mode              `json:"initial_mode"`
	ExplainEnabled     bool              `json:"explain_enabled"`
	ExplainProvider    string            `json:"explain_provider,omitempty"`
	OllamaModel        string            `json:"ollama_model,omitempty"`
	HasDiff            bool              `json:"has_diff"`
	BaseRef            string            `json:"base_ref,omitempty"`
	BaseCommit         string            `json:"base_commit,omitempty"`
	HeadRef            string            `json:"head_ref,omitempty"`
	SliceCount         int               `json:"slice_count"`
	NodeCount          int               `json:"node_count"`
	EdgeCount          int               `json:"edge_count"`
	UnguardedSinkCount int               `json:"unguarded_sink_count"`
	DiffSummary        *diff.DiffSummary `json:"diff_summary,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
}

// Server serves the hardened embedded Shadesmar SPA over 127.0.0.1:0.
type Server struct {
	graph          *graph.ArchGraph
	delta          *diff.DeltaGraph
	sliceByID      map[string]graph.FeatureSlice
	initialMode    Mode
	explainEnabled bool
	explainer      *explain.Service
	repoPath       string
	version        string

	token   string
	ln      net.Listener
	addr    string
	portStr string
	handler http.Handler
	httpSrv *http.Server
}

// NewServer binds strictly to 127.0.0.1:0, generates a CSPRNG session token,
// and prepares the hardened embedded UI HTTP server.
func NewServer(cfg Config) (*Server, error) {
	g := cfg.Graph
	if g == nil && cfg.Delta != nil {
		g = cfg.Delta.Graph
	}
	if g == nil {
		return nil, fmt.Errorf("ui server requires a non-nil ArchGraph")
	}

	// Ensure slices and reverse blast-radius index are populated.
	if len(g.Slices) == 0 && len(g.Nodes) > 0 {
		if err := g.BuildFeatureSlices(graph.SliceOptions{}); err != nil {
			return nil, fmt.Errorf("build feature slices: %w", err)
		}
	} else {
		g.Normalize()
		if err := g.Validate(); err != nil {
			return nil, fmt.Errorf("validate graph: %w", err)
		}
	}

	mode := ModeArchitecture
	if strings.TrimSpace(cfg.InitialMode) != "" {
		mode = Mode(strings.TrimSpace(cfg.InitialMode))
		if !mode.Valid() {
			return nil, fmt.Errorf("invalid initial mode %q (allowed: architecture, security, diff)", cfg.InitialMode)
		}
	}

	ver := strings.TrimSpace(cfg.Version)
	if ver == "" {
		ver = version.Version
	}

	explainer := cfg.Explainer
	if cfg.ExplainEnabled && explainer == nil {
		var expErr error
		explainer, expErr = explain.NewService(explain.Options{
			OllamaHost: os.Getenv("OLLAMA_HOST"),
			RepoPath:   cfg.RepoPath,
		})
		if expErr != nil {
			return nil, fmt.Errorf("init explainer: %w", expErr)
		}
	}

	token, err := generateSessionToken()
	if err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen 127.0.0.1:0: %w", err)
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		_ = ln.Close()
		return nil, fmt.Errorf("listener bound unexpected address %v", ln.Addr())
	}

	sliceByID := make(map[string]graph.FeatureSlice, len(g.Slices))
	for _, sl := range g.Slices {
		sliceByID[sl.FeatureID] = sl
	}

	s := &Server{
		graph:          g,
		delta:          cfg.Delta,
		sliceByID:      sliceByID,
		initialMode:    mode,
		explainEnabled: cfg.ExplainEnabled,
		explainer:      explainer,
		repoPath:       strings.TrimSpace(cfg.RepoPath),
		version:        ver,
		token:          token,
		ln:             ln,
		addr:           ln.Addr().String(),
		portStr:        fmt.Sprintf("%d", tcpAddr.Port),
	}

	s.handler = s.buildHandler()
	s.httpSrv = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	return s, nil
}

// Addr returns the bound loopback host:port (127.0.0.1:<port>).
func (s *Server) Addr() string {
	return s.addr
}

// BaseURL returns the base loopback HTTP URL without the session token fragment.
func (s *Server) BaseURL() string {
	return "http://" + s.addr
}

// URL returns the launch URL carrying the CSPRNG session token in the URL fragment.
func (s *Server) URL() string {
	return "http://" + s.addr + "/#token=" + s.token
}

// Token returns the per-process CSPRNG session token required on /api/* requests.
func (s *Server) Token() string {
	return s.token
}

// Handler returns the hardened HTTP handler (for testing or direct inspection).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Serve runs the HTTP server until ctx is canceled, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	errCh := make(chan error, 1)
	go func() {
		err := s.httpSrv.Serve(s.ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.httpSrv.Shutdown(shutdownCtx); err != nil {
			_ = s.httpSrv.Close()
		}
		return <-errCh
	}
}

// Close immediately closes the underlying listener and HTTP server.
func (s *Server) Close() error {
	err := s.httpSrv.Close()
	if s.ln != nil {
		if lnErr := s.ln.Close(); lnErr != nil && !errors.Is(lnErr, net.ErrClosed) && err == nil {
			err = lnErr
		}
	}
	return err
}

func generateSessionToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleStaticIndex)
	mux.HandleFunc("/index.html", s.handleStaticIndex)
	mux.HandleFunc("/styles.css", s.handleStaticCSS)
	mux.HandleFunc("/app.js", s.handleStaticJS)

	mux.Handle("/api/meta", s.protectAPI(http.HandlerFunc(s.handleAPIMeta)))
	mux.Handle("/api/graph", s.protectAPI(http.HandlerFunc(s.handleAPIGraph)))
	mux.Handle("/api/diff", s.protectAPI(http.HandlerFunc(s.handleAPIDiff)))
	mux.Handle("/api/slice", s.protectAPI(http.HandlerFunc(s.handleAPISlice)))
	mux.Handle("/api/blast-radius", s.protectAPI(http.HandlerFunc(s.handleAPIBlastRadius)))
	mux.Handle("/api/explain", s.protectAPI(http.HandlerFunc(s.handleAPIExplain)))
	mux.Handle("/api/explain/submit", s.protectAPI(http.HandlerFunc(s.handleAPIExplainSubmit)))

	return s.withSecurityBaseline(mux)
}

func (s *Server) withSecurityBaseline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", cspHeader)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")

		if !s.isAllowedHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden host")
			return
		}

		if s.explainEnabled && r.URL.Path == "/api/explain/submit" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) protectAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site, Origin")

		// Enforce Fetch Metadata and Origin checks before token verification to prevent cross-site probing.
		if site := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); site != "" {
			if site != "same-origin" && site != "none" {
				writeJSONError(w, http.StatusForbidden, "cross-site request blocked")
				return
			}
		}

		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !s.isAllowedOrigin(origin, r.Host) {
				writeJSONError(w, http.StatusForbidden, "disallowed origin")
				return
			}
		}

		if r.URL.Query().Has("token") {
			writeJSONError(w, http.StatusForbidden, "query token rejected; pass X-Shadesmar-Token header")
			return
		}

		provided := extractBearerOrHeaderToken(r)
		if len(provided) != len(s.token) || subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "invalid or missing session token")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedHost(rawHost string) bool {
	if rawHost == "" || strings.ContainsAny(rawHost, " \t\r\n@/?#\\") {
		return false
	}
	host, port, err := net.SplitHostPort(rawHost)
	if err != nil {
		return false
	}
	if port != s.portStr {
		return false
	}
	return host == "127.0.0.1" || strings.EqualFold(host, "localhost")
}

func (s *Server) isAllowedOrigin(rawOrigin, reqHost string) bool {
	if strings.ContainsAny(rawOrigin, " \t\r\n@\\") {
		return false
	}
	u, err := url.Parse(rawOrigin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	return s.isAllowedHost(u.Host) && strings.EqualFold(u.Host, reqHost)
}

func extractBearerOrHeaderToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Shadesmar-Token")); tok != "" {
		return tok
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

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
