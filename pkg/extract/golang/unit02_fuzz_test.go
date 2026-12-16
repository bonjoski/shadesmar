package golang

import (
	"context"
	"go/parser"
	"go/token"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

func FuzzUnit02ASTDispatchersAndWrappers(f *testing.F) {
	f.Add(`package main
import ("net/http"; "os"; "os/exec")
func mw(n http.Handler) http.Handler { return n }
func main() {
	m := http.NewServeMux()
	m.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) { _ = exec.Command("id") })
	_ = &http.Server{Handler: mw(mw(m))}
	switch os.Args[1] {
	case "run":
		_ = exec.Command("id")
	}
}
func rpc(m string, p struct{ Name string }) {
	switch m {
	case "tools/call":
		switch p.Name {
		case "t":
			_ = exec.Command("id")
		}
	}
}
`)
	f.Add(`package main
import "net/http"
func mw(n http.Handler) http.Handler { return n }
func f() http.Handler { return mw(f()) }
func main() {
	var a, b http.Handler
	a = mw(b)
	b = mw(a)
	_ = &http.Server{Handler: a}
	_ = http.ListenAndServe(":0", f())
}
`)

	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 32<<10 {
			return
		}
		fset := token.NewFileSet()
		astFile, err := parser.ParseFile(fset, "fuzz.go", src, 0)
		if err != nil || astFile == nil {
			return
		}
		pkgName := "main"
		if astFile.Name != nil && astFile.Name.Name != "" {
			pkgName = astFile.Name.Name
		}
		pf := &parsedFile{
			relPath: "fuzz.go",
			pkgPath: pkgName,
			pkgName: pkgName,
			fset:    fset,
			file:    astFile,
			imports: collectImports(astFile),
		}
		gb := newGraphBuilder(Config{}, []*parsedFile{pf}, nil)
		gb.run(context.Background())
		res := gb.result()
		g := &graph.ArchGraph{
			SchemaVersion: graph.SchemaVersion,
			Nodes:         res.Nodes,
			Edges:         res.Edges,
		}
		g.Normalize()
		if err := g.BuildFeatureSlices(graph.SliceOptions{}); err != nil {
			t.Fatalf("BuildFeatureSlices failed on fuzz AST: %v", err)
		}
	})
}
