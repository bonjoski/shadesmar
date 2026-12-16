package golang_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func TestUnit03CGoGracefulASTFallback(t *testing.T) {
	// Even if a caller sets CGO_ENABLED=1 or GOPACKAGESDRIVER in the parent environment,
	// Shadesmar must enforce CGO_ENABLED=0 and GOPACKAGESDRIVER=off and degrade gracefully via AST.
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("GOPACKAGESDRIVER", "/nonexistent/driver")

	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/cgoapp\n\ngo 1.27.5\n")

	// Package 1: mixed Go + CGo file importing "C" (causes type errors under CGO_ENABLED=0).
	writeFixtureFile(t, dir, "native/bridge.go", `package native

/*
#include <stdlib.h>
*/
import "C"

import (
	"crypto/tls"
	"os"
	"os/exec"
)

func NativeExec(name string) {
	_ = C.getenv(C.CString(name))
	root, err := os.OpenRoot(".")
	if err == nil {
		defer root.Close()
		_, _ = root.Open("config.json")
	}
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
	_ = exec.Command("uname", "-a")
}
`)

	writeFixtureFile(t, dir, "native/api.go", `package native

import (
	"net/http"
	"os"
)

func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/cgo-run", handleCGoRun)
	mux.HandleFunc("/cgo-inline", func(w http.ResponseWriter, r *http.Request) {
		root, err := os.OpenRoot(".")
		if err == nil {
			defer root.Close()
			_, _ = root.Open("inline.json")
		}
	})
}

func handleCGoRun(w http.ResponseWriter, r *http.Request) {
	_ = r.Header.Get("X-Request-Id")
	NativeExec("DEMO")
}
`)

	// Package 3: pure-Go package with //go:build !(cgo) must NOT emit cgo_degraded.
	writeFixtureFile(t, dir, "purego/pure.go", `//go:build !(cgo)

package purego

func PureHelper() string { return "ok" }
`)

	// Package 2: pure-CGo build-constrained package (excluded by CGO_ENABLED=0 build constraints).
	writeFixtureFile(t, dir, "cgoonly/tool.go", `//go:build cgo

package cgoonly

import "C"

import (
	"flag"
	"net"
	"os"
)

func RunTool(args []string) {
	fs := flag.NewFlagSet("cgo-tool", flag.ContinueOnError)
	_ = fs.Parse(args)
	_, _ = net.Dial("tcp", "127.0.0.1:9000")
	_, _ = os.ReadFile("state.dat")
}
`)

	g := runExtract(t, dir, extract.Request{})

	var hasNativeWarn, hasCgoOnlyWarn bool
	for _, w := range g.Warnings {
		if strings.HasPrefix(w, "cgo_degraded:example.com/cgoapp/native") {
			hasNativeWarn = true
		}
		if strings.HasPrefix(w, "cgo_degraded:example.com/cgoapp/cgoonly") {
			hasCgoOnlyWarn = true
		}
		if strings.HasPrefix(w, "cgo_degraded:example.com/cgoapp/purego") {
			t.Fatalf("unexpected cgo_degraded warning on //go:build !(cgo) package: %v", g.Warnings)
		}
	}
	if !hasNativeWarn || !hasCgoOnlyWarn {
		t.Fatalf("expected cgo_degraded warnings for both CGo packages, got warnings=%v", g.Warnings)
	}

	var hasRoute, hasCLI, hasExec, hasOpenRootFS, hasTLSStrict, hasNetDial, hasReadFile bool
	for _, n := range g.Nodes {
		switch {
		case n.Layer == graph.LayerSurface && n.Kind == "http_route" && n.Name == "/cgo-run":
			hasRoute = true
			if n.TrustBoundary != graph.TrustBoundaryNetworkHTTP {
				t.Fatalf("expected network_http trust_boundary on /cgo-run, got %q", n.TrustBoundary)
			}
		case n.Layer == graph.LayerSurface && n.Kind == "cli_cmd" && n.Name == "cgo-tool":
			hasCLI = true
			if n.TrustBoundary != graph.TrustBoundaryLocalCLI {
				t.Fatalf("expected local_cli trust_boundary on cgo-tool, got %q", n.TrustBoundary)
			}
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkExec && strings.Contains(n.Name, "Command"):
			hasExec = true
			if n.Metadata["missing_context"] != "true" {
				t.Fatalf("expected missing_context=true on AST-fallback exec.Command, got %#v", n.Metadata)
			}
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS && strings.Contains(n.Name, "Open"):
			hasOpenRootFS = true
			if !slices.Contains(n.Controls, "open_root") {
				t.Fatalf("expected open_root control on *os.Root.Open in CGo AST fallback, got %#v", n.Controls)
			}
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkTLS && n.Name == "tls.Config":
			hasTLSStrict = true
			if !slices.Contains(n.Controls, "tls_strict") {
				t.Fatalf("expected tls_strict badge in CGo AST fallback, got %#v", n.Controls)
			}
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSSRF && n.Name == "net.Dial":
			hasNetDial = true
			if n.Metadata["missing_timeout"] != "true" || n.Metadata["missing_context"] != "true" {
				t.Fatalf("expected missing_timeout/missing_context on net.Dial in cgoonly fallback, got %#v", n.Metadata)
			}
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS && n.Name == "os.ReadFile":
			hasReadFile = true
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSSRF && strings.Contains(n.Name, "Header"):
			t.Fatalf("unexpected SSRF false positive on Header.Get in CGo fallback: %#v", n)
		}
	}

	if !hasRoute || !hasCLI || !hasExec || !hasOpenRootFS || !hasTLSStrict || !hasNetDial || !hasReadFile {
		t.Fatalf("CGo AST fallback missing nodes: route=%t cli=%t exec=%t openRootFS=%t tls=%t dial=%t readFile=%t\nnodes=%#v",
			hasRoute, hasCLI, hasExec, hasOpenRootFS, hasTLSStrict, hasNetDial, hasReadFile, g.Nodes)
	}
	var inlineGuardedFS bool
	for _, sl := range g.Slices {
		if sl.Entrypoint.Name == "/cgo-inline" {
			for _, n := range sl.Nodes {
				if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS && slices.Contains(n.Controls, "open_root") {
					inlineGuardedFS = true
				}
			}
		}
	}
	if !inlineGuardedFS {
		t.Fatalf("expected /cgo-inline FuncLit slice to retain *os.Root.Open with open_root control")
	}
}

func TestUnit03TrustBoundariesAndMissingContextTimeoutMetadata(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/trustdemo\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "grpc/grpc.go", `package grpc

type Server struct{}
`)
	writeFixtureFile(t, dir, "mcp/mcp.go", `package mcp

type Server struct{}
func (s *Server) AddTool(name string, fn func()) {}
`)
	writeFixtureFile(t, dir, "pb/service.go", `package pb

import "example.com/trustdemo/grpc"

type EchoServer interface {
	Echo()
}

func RegisterEchoServer(s *grpc.Server, impl EchoServer) {}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"context"
	"flag"
	"net"
	"net/http"
	"os/exec"
	"time"

	"example.com/trustdemo/grpc"
	"example.com/trustdemo/mcp"
	"example.com/trustdemo/pb"
)

type echoImpl struct{}

func (e *echoImpl) Echo() {
	_, _ = net.Dial("tcp", "127.0.0.1:8080")
}

func main() {
	http.HandleFunc("/api/run", handleHTTP)
	pb.RegisterEchoServer(&grpc.Server{}, &echoImpl{})
	(&mcp.Server{}).AddTool("run_tool", handleMCP)

	fs := flag.NewFlagSet("local-cli", flag.ContinueOnError)
	_ = fs.Parse(nil)
	runCLI()
}

func handleHTTP(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
	_ = exec.CommandContext(context.Background(), "id")
}

func handleMCP() {
	d := &net.Dialer{Timeout: 5 * time.Second}
	_, _ = d.Dial("tcp", "127.0.0.1:9001")
	_, _ = d.DialContext(context.Background(), "tcp", "127.0.0.1:9002")
}

func runCLI() {
	_, _ = net.DialTimeout("tcp", "127.0.0.1:9003", 2*time.Second)
}
`)

	g := runExtract(t, dir, extract.Request{})

	// Verify TrustBoundary on every surface node and corresponding FeatureSlice.
	wantBoundaries := map[string]graph.TrustBoundary{
		"http_route":   graph.TrustBoundaryNetworkHTTP,
		"grpc_service": graph.TrustBoundaryNetworkGRPC,
		"mcp_tool":     graph.TrustBoundaryMCPTool,
		"cli_cmd":      graph.TrustBoundaryLocalCLI,
	}
	seenKinds := make(map[string]bool)
	for _, n := range g.Nodes {
		if n.Layer != graph.LayerSurface {
			continue
		}
		want, ok := wantBoundaries[n.Kind]
		if !ok {
			t.Fatalf("unexpected surface kind %q", n.Kind)
		}
		if n.TrustBoundary != want {
			t.Fatalf("surface %s (%s) TrustBoundary = %q, want %q", n.ID, n.Kind, n.TrustBoundary, want)
		}
		seenKinds[n.Kind] = true
	}
	for k := range wantBoundaries {
		if !seenKinds[k] {
			t.Fatalf("missing surface kind %q in extracted nodes", k)
		}
	}
	for _, sl := range g.Slices {
		if sl.TrustBoundary != sl.Entrypoint.TrustBoundary || sl.TrustBoundary == "" {
			t.Fatalf("slice %q TrustBoundary=%q does not match entrypoint %q", sl.FeatureID, sl.TrustBoundary, sl.Entrypoint.TrustBoundary)
		}
	}

	// Verify missing_context / missing_timeout metadata differentiation.
	var sawCmd, sawCmdCtx, sawDial, sawDialTimeout, sawDialerDial, sawDialerCtx bool
	for _, n := range g.Nodes {
		if n.Layer != graph.LayerSink {
			continue
		}
		switch n.Name {
		case "os/exec.Command":
			sawCmd = true
			if n.Metadata["missing_context"] != "true" {
				t.Fatalf("os/exec.Command missing metadata[missing_context]=true: %#v", n.Metadata)
			}
		case "os/exec.CommandContext":
			sawCmdCtx = true
			if n.Metadata["missing_context"] != "" || n.Metadata["missing_timeout"] != "" {
				t.Fatalf("os/exec.CommandContext must not tag missing_context/timeout: %#v", n.Metadata)
			}
		case "net.Dial":
			sawDial = true
			if n.Metadata["missing_timeout"] != "true" || n.Metadata["missing_context"] != "true" {
				t.Fatalf("net.Dial expected missing_timeout=true and missing_context=true, got %#v", n.Metadata)
			}
		case "net.DialTimeout":
			sawDialTimeout = true
			if n.Metadata["missing_timeout"] != "" || n.Metadata["missing_context"] != "" {
				t.Fatalf("net.DialTimeout must not tag missing_timeout/missing_context: %#v", n.Metadata)
			}
		case "*net.Dialer.Dial", "net.Dialer.Dial":
			sawDialerDial = true
			if n.Metadata["missing_context"] != "true" {
				t.Fatalf("%s expected missing_context=true, got %#v", n.Name, n.Metadata)
			}
		case "*net.Dialer.DialContext", "net.Dialer.DialContext":
			sawDialerCtx = true
			if n.Metadata["missing_context"] != "" || n.Metadata["missing_timeout"] != "" {
				t.Fatalf("%s must not tag missing_context/timeout: %#v", n.Name, n.Metadata)
			}
		}
	}
	if !sawCmd || !sawCmdCtx || !sawDial || !sawDialTimeout || !sawDialerDial || !sawDialerCtx {
		t.Fatalf("missing expected sinks: cmd=%t cmdCtx=%t dial=%t dialTimeout=%t dialerDial=%t dialerCtx=%t\nnodes=%#v",
			sawCmd, sawCmdCtx, sawDial, sawDialTimeout, sawDialerDial, sawDialerCtx, g.Nodes)
	}
}

func TestUnit03BuildConstraintCGoMarkersNoFalsePositives(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/buildtags\n\ngo 1.27.5\n")

	// Pure-Go packages with negated OS or optional cgo build constraints must NOT emit cgo_degraded.
	pureCases := []struct {
		rel  string
		body string
	}{
		{"notwin/a.go", "//go:build !windows\n\npackage notwin\nfunc F() {}\n"},
		{"notunix/a.go", "//go:build !unix\n\npackage notunix\nfunc F() {}\n"},
		{"linuxonly/a.go", "//go:build linux && !android\n\npackage linuxonly\nfunc F() {}\n"},
		{"nocgo/a.go", "//go:build !cgo\n\npackage nocgo\nfunc F() {}\n"},
		{"either/a.go", "//go:build cgo || purego\n\npackage either\nfunc F() {}\n"},
	}
	for _, tc := range pureCases {
		writeFixtureFile(t, dir, tc.rel, tc.body)
	}

	// Packages requiring cgo in every branch MUST emit cgo_degraded.
	writeFixtureFile(t, dir, "darwincgo/a.go", "//go:build darwin && cgo\n\npackage darwincgo\nfunc F() {}\n")
	writeFixtureFile(t, dir, "multicgo/a.go", "//go:build (darwin && cgo) || (linux && cgo)\n\npackage multicgo\nfunc F() {}\n")

	g := runExtract(t, dir, extract.Request{})

	cgoWarnPkgs := make(map[string]bool)
	for _, w := range g.Warnings {
		if strings.HasPrefix(w, "cgo_degraded:") {
			rest := strings.TrimPrefix(w, "cgo_degraded:")
			pkg, _, _ := strings.Cut(rest, ":")
			cgoWarnPkgs[pkg] = true
		}
	}

	for _, purePkg := range []string{
		"example.com/buildtags/notwin",
		"example.com/buildtags/notunix",
		"example.com/buildtags/linuxonly",
		"example.com/buildtags/nocgo",
		"example.com/buildtags/either",
	} {
		if cgoWarnPkgs[purePkg] {
			t.Fatalf("unexpected cgo_degraded warning on pure-Go package %s: warnings=%v", purePkg, g.Warnings)
		}
	}

	for _, reqPkg := range []string{
		"example.com/buildtags/darwincgo",
		"example.com/buildtags/multicgo",
	} {
		if !cgoWarnPkgs[reqPkg] {
			t.Fatalf("expected cgo_degraded warning on cgo-required package %s: warnings=%v", reqPkg, g.Warnings)
		}
	}
}
