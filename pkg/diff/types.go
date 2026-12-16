package diff

import (
	"errors"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

const (
	// SchemaVersion identifies the canonical Shadesmar PR diff & trust-boundary JSON schema.
	SchemaVersion = "shadesmar.diff.v1"

	// MaxSnapshotFiles caps the number of Go/config files materialized for a git ref snapshot.
	MaxSnapshotFiles = 20000
	// MaxSnapshotBytes caps total materialized bytes for a git ref snapshot (256 MiB).
	MaxSnapshotBytes = 256 << 20
	// MaxGitOutputBytes caps stdout collected from git metadata/diff commands (64 MiB).
	MaxGitOutputBytes = 64 << 20
	// MaxGitRefLen caps the length of user-supplied git ref strings.
	MaxGitRefLen = 256
)

var (
	// ErrInvalidGitRef indicates a user-supplied git ref failed fail-closed validation.
	ErrInvalidGitRef = errors.New("invalid git ref")
	// ErrGitFailed indicates a hardened git inspection command failed.
	ErrGitFailed = errors.New("git inspection failed")
)

// Options configures base-vs-head architecture and trust-boundary analysis.
type Options struct {
	RepoPath       string
	BaseRef        string
	HeadRef        string
	Extractors     *extract.Registry
	ExtractRequest extract.Request
	SliceOptions   graph.SliceOptions
}

// LineRange identifies an inclusive 1-based line interval modified in a head file.
type LineRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// ChangedFile records a repository-relative file touched between base and head.
type ChangedFile struct {
	Path   string          `json:"path"`
	Status graph.DiffState `json:"status"`
}

// RepoChanges holds git file-status and unified-diff hunk metadata between base and head.
type RepoChanges struct {
	ChangedFiles      []ChangedFile
	TouchedLines      map[string][]LineRange
	NewUntrackedFiles map[string]bool
	Warnings          []string
}

// TrustFindingKind categorizes security and trust-boundary changes detected across a diff.
type TrustFindingKind string

const (
	FindingNewUnguardedPath    TrustFindingKind = "new_unguarded_path"
	FindingRemovedControl      TrustFindingKind = "removed_control"
	FindingWeakenedTLS         TrustFindingKind = "weakened_tls"
	FindingNewExposedSurface   TrustFindingKind = "new_exposed_surface"
	FindingNewPrivilegedSink   TrustFindingKind = "new_privileged_sink"
	FindingExpandedBlastRadius TrustFindingKind = "expanded_blast_radius"
)

// Severity ranks TrustFinding urgency.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityInfo     Severity = "INFO"
)

// TrustFinding describes an architectural or trust-boundary risk introduced by a diff.
type TrustFinding struct {
	ID           string           `json:"id"`
	Kind         TrustFindingKind `json:"kind"`
	Severity     Severity         `json:"severity"`
	Title        string           `json:"title"`
	Detail       string           `json:"detail"`
	EntrypointID string           `json:"entrypoint_id,omitempty"`
	NodeID       string           `json:"node_id,omitempty"`
	EdgeFrom     string           `json:"edge_from,omitempty"`
	EdgeTo       string           `json:"edge_to,omitempty"`
	SinkClass    graph.SinkClass  `json:"sink_class,omitempty"`
	File         string           `json:"file,omitempty"`
	Line         int              `json:"line,omitempty"`
	LostControls []string         `json:"lost_controls,omitempty"`
}

// DiffSummary aggregates node, edge, and trust-boundary counts across a DeltaGraph.
type DiffSummary struct {
	AddedNodes           int `json:"added_nodes"`
	ModifiedNodes        int `json:"modified_nodes"`
	RemovedNodes         int `json:"removed_nodes"`
	AddedEdges           int `json:"added_edges"`
	ModifiedEdges        int `json:"modified_edges"`
	RemovedEdges         int `json:"removed_edges"`
	NewUnguardedPaths    int `json:"new_unguarded_paths"`
	RemovedControlsCount int `json:"removed_controls_count"`
	TotalFindings        int `json:"total_findings"`
}

// DeltaGraph is the canonical base-vs-head comparison and trust-boundary analysis result.
type DeltaGraph struct {
	SchemaVersion string           `json:"schema_version"`
	RepoName      string           `json:"repo_name,omitempty"`
	BaseRef       string           `json:"base_ref"`
	BaseCommit    string           `json:"base_commit,omitempty"`
	HeadRef       string           `json:"head_ref,omitempty"`
	ChangedFiles  []ChangedFile    `json:"changed_files,omitempty"`
	Graph         *graph.ArchGraph `json:"graph"`
	RemovedNodes  []graph.Node     `json:"removed_nodes,omitempty"`
	RemovedEdges  []graph.Edge     `json:"removed_edges,omitempty"`
	Findings      []TrustFinding   `json:"findings"`
	Summary       DiffSummary      `json:"summary"`
	Warnings      []string         `json:"warnings,omitempty"`
}
