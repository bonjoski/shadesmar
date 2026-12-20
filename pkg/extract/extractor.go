package extract

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

// ErrMaxFilesExceeded is returned when repository extraction exceeds Request.MaxFiles.
var ErrMaxFilesExceeded = errors.New("extract: max_files_per_scan limit exceeded")

// Request configures bounded, read-only repository extraction.
type Request struct {
	MaxFileBytes int64
	MaxFiles     int
	IncludeTests bool
	ConfigPath   string
}

func (r Request) normalized() (Request, error) {
	if r.MaxFileBytes <= 0 || r.MaxFileBytes > graph.MaxFileBytes {
		r.MaxFileBytes = graph.MaxFileBytes
	}
	if r.ConfigPath != "" {
		if filepath.IsAbs(r.ConfigPath) {
			return Request{}, fmt.Errorf("config path %q must be repository-relative", r.ConfigPath)
		}
		clean := filepath.Clean(r.ConfigPath)
		if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return Request{}, fmt.Errorf("config path %q escapes repository root", r.ConfigPath)
		}
		r.ConfigPath = clean
	}
	return r, nil
}

// Result holds the raw graph elements produced by a single LayerExtractor.
type Result struct {
	Nodes    []graph.Node
	Edges    []graph.Edge
	Warnings []string
}

// LayerExtractor extracts architectural nodes and trust-boundary edges from a
// confined repository root without executing repository code.
type LayerExtractor interface {
	Name() string
	Languages() []string
	Detect(ctx context.Context, root *os.Root) (bool, error)
	Extract(ctx context.Context, root *os.Root, req Request) (*Result, error)
}

// Registry manages registered LayerExtractor implementations in a concurrency-safe manner.
type Registry struct {
	mu         sync.RWMutex
	extractors map[string]LayerExtractor
}

// NewRegistry returns an empty LayerExtractor registry.
func NewRegistry() *Registry {
	return &Registry{
		extractors: make(map[string]LayerExtractor),
	}
}

// Register adds an extractor to the registry, rejecting nil, empty, or duplicate names.
func (r *Registry) Register(e LayerExtractor) error {
	if r == nil {
		return fmt.Errorf("registry is nil")
	}
	if e == nil {
		return fmt.Errorf("extractor is nil")
	}
	name := strings.TrimSpace(e.Name())
	if name == "" {
		return fmt.Errorf("extractor name must not be empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.extractors[name]; exists {
		return fmt.Errorf("duplicate extractor %q", name)
	}
	r.extractors[name] = e
	return nil
}

// Extractors returns a deterministic, name-sorted snapshot of registered extractors.
func (r *Registry) Extractors() []LayerExtractor {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make([]string, 0, len(r.extractors))
	for name := range r.extractors {
		names = append(names, name)
	}
	slices.Sort(names)

	out := make([]LayerExtractor, 0, len(names))
	for _, name := range names {
		out = append(out, r.extractors[name])
	}
	return out
}

// RunAll opens repoPath through os.OpenRoot, detects applicable extractors,
// merges their outputs deterministically, and returns a normalized, validated ArchGraph.
func (r *Registry) RunAll(ctx context.Context, repoPath string, req Request) (*graph.ArchGraph, error) {
	if r == nil {
		return nil, fmt.Errorf("registry is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(repoPath) == "" {
		return nil, fmt.Errorf("repository path must not be empty")
	}

	normReq, err := req.normalized()
	if err != nil {
		return nil, err
	}

	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve repository path %q: %w", repoPath, err)
	}

	root, err := os.OpenRoot(absRepo)
	if err != nil {
		return nil, fmt.Errorf("open repository root %q: %w", absRepo, err)
	}
	defer root.Close()

	extractors := r.Extractors()
	out := &graph.ArchGraph{
		SchemaVersion: graph.SchemaVersion,
		RepoName:      filepath.Base(absRepo),
		Nodes:         make([]graph.Node, 0),
		Edges:         make([]graph.Edge, 0),
	}

	seenNodes := make(map[string]int)
	type edgeKey struct {
		from string
		to   string
		kind graph.EdgeKind
	}
	seenEdges := make(map[edgeKey]int)

	for _, ext := range extractors {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ok, err := ext.Detect(ctx, root)
		if err != nil {
			return nil, fmt.Errorf("detect %s: %w", ext.Name(), err)
		}
		if !ok {
			continue
		}

		res, err := ext.Extract(ctx, root, normReq)
		if err != nil {
			return nil, fmt.Errorf("extract %s: %w", ext.Name(), err)
		}
		if res == nil {
			continue
		}

		out.Warnings = append(out.Warnings, res.Warnings...)
		for _, n := range res.Nodes {
			if idx, dup := seenNodes[n.ID]; dup {
				out.Warnings = append(out.Warnings, fmt.Sprintf("duplicate node %q merged from extractor %s", n.ID, ext.Name()))
				out.Nodes[idx].Controls = append(out.Nodes[idx].Controls, n.Controls...)
				out.Nodes[idx].ReverseReachableFrom = append(out.Nodes[idx].ReverseReachableFrom, n.ReverseReachableFrom...)
				continue
			}
			seenNodes[n.ID] = len(out.Nodes)
			out.Nodes = append(out.Nodes, n)
		}

		for _, e := range res.Edges {
			k := edgeKey{from: e.From, to: e.To, kind: e.Kind}
			if idx, dup := seenEdges[k]; dup {
				out.Edges[idx].Controls = append(out.Edges[idx].Controls, e.Controls...)
				if e.UnguardedRisk {
					out.Edges[idx].UnguardedRisk = true
				}
				continue
			}
			seenEdges[k] = len(out.Edges)
			out.Edges = append(out.Edges, e)
		}
	}

	out.Normalize()
	if err := out.BuildFeatureSlices(graph.SliceOptions{}); err != nil {
		return nil, fmt.Errorf("build feature slices: %w", err)
	}
	return out, nil
}
