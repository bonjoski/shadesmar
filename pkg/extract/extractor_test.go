package extract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

type mockExtractor struct {
	name      string
	languages []string
	detected  bool
	detectErr error
	result    *Result
	extErr    error
	onCall    func(name string)
}

func (m *mockExtractor) Name() string        { return m.name }
func (m *mockExtractor) Languages() []string { return m.languages }
func (m *mockExtractor) Detect(ctx context.Context, root *os.Root) (bool, error) {
	if m.onCall != nil {
		m.onCall("detect:" + m.name)
	}
	if m.detectErr != nil {
		return false, m.detectErr
	}
	return m.detected, nil
}
func (m *mockExtractor) Extract(ctx context.Context, root *os.Root, req Request) (*Result, error) {
	if m.onCall != nil {
		m.onCall("extract:" + m.name)
	}
	if req.MaxFileBytes != graph.MaxFileBytes {
		return nil, errors.New("expected normalized MaxFileBytes")
	}
	if m.extErr != nil {
		return nil, m.extErr
	}
	return m.result, nil
}

func TestRegistryRegisterValidation(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(nil); err == nil {
		t.Fatal("expected error registering nil extractor")
	}
	if err := reg.Register(&mockExtractor{name: "  "}); err == nil {
		t.Fatal("expected error registering empty name")
	}
	if err := reg.Register(&mockExtractor{name: "go"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := reg.Register(&mockExtractor{name: "go"}); err == nil {
		t.Fatal("expected error registering duplicate extractor")
	}
}

func TestRegistryRunAllDeterministicMergeAndSkip(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	record := func(s string) { calls = append(calls, s) }

	reg := NewRegistry()
	if err := reg.Register(&mockExtractor{
		name:     "ts-unused",
		detected: false,
		onCall:   record,
		result: &Result{
			Nodes: []graph.Node{{ID: "should-not-appear", Layer: graph.LayerSurface}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&mockExtractor{
		name:     "b-second",
		detected: true,
		onCall:   record,
		result: &Result{
			Nodes: []graph.Node{
				{ID: "sink:sql:q", Layer: graph.LayerSink, SinkClass: graph.SinkSQL, Name: "q"},
				{ID: "domain:svc", Layer: graph.LayerDomain, Name: "svc", Controls: []string{"rbac"}},
			},
			Edges: []graph.Edge{
				{From: "domain:svc", To: "sink:sql:q", Kind: graph.EdgeCalls},
			},
			Warnings: []string{"warn-b"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&mockExtractor{
		name:     "a-first",
		detected: true,
		onCall:   record,
		result: &Result{
			Nodes: []graph.Node{
				{ID: "surface:http:GET:/", Layer: graph.LayerSurface, Name: "GET /"},
				{ID: "domain:svc", Layer: graph.LayerDomain, Name: "svc", Controls: []string{"auth"}},
			},
			Edges: []graph.Edge{
				{From: "surface:http:GET:/", To: "domain:svc", Kind: graph.EdgeRoutesTo},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	g, err := reg.RunAll(context.Background(), dir, Request{})
	if err != nil {
		t.Fatalf("RunAll() error: %v", err)
	}

	wantCalls := []string{
		"detect:a-first", "extract:a-first",
		"detect:b-second", "extract:b-second",
		"detect:ts-unused",
	}
	if strings.Join(calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("call order = %v, want %v", calls, wantCalls)
	}

	if len(g.Nodes) != 3 {
		t.Fatalf("len(g.Nodes) = %d, want 3", len(g.Nodes))
	}
	if len(g.Edges) != 2 {
		t.Fatalf("len(g.Edges) = %d, want 2", len(g.Edges))
	}
	if g.RepoName != filepath.Base(dir) {
		t.Fatalf("RepoName = %q, want %q", g.RepoName, filepath.Base(dir))
	}

	// Verify merged controls on domain:svc
	var foundDomain bool
	for _, n := range g.Nodes {
		if n.ID == "domain:svc" {
			foundDomain = true
			if len(n.Controls) != 2 || n.Controls[0] != "auth" || n.Controls[1] != "rbac" {
				t.Fatalf("merged Controls = %v, want [auth rbac]", n.Controls)
			}
		}
	}
	if !foundDomain {
		t.Fatal("missing merged node domain:svc")
	}
}

func TestRegistryRunAllOpenRootFailsMissingDir(t *testing.T) {
	reg := NewRegistry()
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	_, err := reg.RunAll(context.Background(), missing, Request{})
	if err == nil || !strings.Contains(err.Error(), "open repository root") {
		t.Fatalf("expected open repository root error, got %v", err)
	}
}

func TestRegistryRunAllContextCanceled(t *testing.T) {
	reg := NewRegistry()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := reg.RunAll(ctx, t.TempDir(), Request{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestRegistryRunAllRejectsEscapingConfigPath(t *testing.T) {
	reg := NewRegistry()
	_, err := reg.RunAll(context.Background(), t.TempDir(), Request{ConfigPath: "../escape.yaml"})
	if err == nil || !strings.Contains(err.Error(), "escapes repository root") {
		t.Fatalf("expected escaping config path error, got %v", err)
	}
}
