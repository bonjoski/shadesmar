package golang

import (
	"fmt"
	"go/ast"
	"path/filepath"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

func (gb *graphBuilder) linkCaseBodyTarget(entryID string, pf *parsedFile, body []ast.Stmt, line int, preControls []string) {
	if len(body) == 0 {
		return
	}
	// Single direct function call (`fn(...)` or `return fn(...)`) without nested calls in args or multi-return calls.
	if call := singleDirectCallInStmts(body); call != nil {
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && !hasNestedCallOrMultiResult(body, call) {
			gb.linkDefWithControls(entryID, def, preControls)
			return
		}
	}

	domID := fmt.Sprintf("domain:inline:%s:%d", pf.relPath, line)
	blk := &ast.BlockStmt{Lbrace: body[0].Pos(), List: body, Rbrace: body[len(body)-1].End()}
	domControls := dedupControls(gb.collectInlineControls(pf, blk))
	accControls := dedupControls(append(append([]string(nil), preControls...), domControls...))
	endLine := line
	if len(body) > 0 {
		endLine = pf.fset.Position(body[len(body)-1].End()).Line
	}
	gb.addNode(graph.Node{
		ID:        domID,
		Layer:     graph.LayerDomain,
		Kind:      "handler",
		Name:      fmt.Sprintf("inline@%s:%d", filepath.Base(pf.relPath), line),
		File:      pf.relPath,
		StartLine: line,
		EndLine:   endLine,
		Controls:  domControls,
	})
	gb.addEdge(graph.Edge{
		From:     entryID,
		To:       domID,
		Kind:     graph.EdgeRoutesTo,
		Controls: accControls,
	})
	gb.traceBlock(pf, "", blk, domID, accControls, map[string]bool{}, 0)
}

func (gb *graphBuilder) linkFuncLitWithControls(entryID string, pf *parsedFile, fl *ast.FuncLit, preControls []string) {
	if fl == nil {
		return
	}
	line := pf.fset.Position(fl.Pos()).Line
	end := pf.fset.Position(fl.End()).Line
	domID := fmt.Sprintf("domain:inline:%s:%d", pf.relPath, line)
	domControls := dedupControls(gb.collectInlineControls(pf, fl.Body))
	accControls := dedupControls(append(append([]string(nil), preControls...), domControls...))
	gb.addNode(graph.Node{
		ID:        domID,
		Layer:     graph.LayerDomain,
		Kind:      "handler",
		Name:      fmt.Sprintf("inline@%s:%d", filepath.Base(pf.relPath), line),
		File:      pf.relPath,
		StartLine: line,
		EndLine:   end,
		Controls:  domControls,
	})
	gb.addEdge(graph.Edge{
		From:     entryID,
		To:       domID,
		Kind:     graph.EdgeRoutesTo,
		Controls: accControls,
	})
	gb.traceBlock(pf, "", fl.Body, domID, accControls, map[string]bool{}, 0)
}

func (gb *graphBuilder) linkDefWithControls(entryID string, def *funcDef, preControls []string) {
	domID := "domain:" + def.key
	domControls := dedupControls(append(
		filterDomainControls(classifyControl(def.name, gb.cfg)),
		gb.collectInlineControls(def.pf, def.decl.Body)...,
	))
	accControls := dedupControls(append(append([]string(nil), preControls...), domControls...))
	gb.addNode(graph.Node{
		ID:        domID,
		Layer:     graph.LayerDomain,
		Kind:      "func",
		Name:      def.key,
		File:      def.pf.relPath,
		StartLine: def.startLine,
		EndLine:   def.endLine,
		Controls:  domControls,
	})
	gb.addEdge(graph.Edge{
		From:     entryID,
		To:       domID,
		Kind:     graph.EdgeRoutesTo,
		Controls: accControls,
	})
	visited := map[string]bool{traceVisitKey(def.key, len(accControls) == 0): true}
	gb.traceBlock(def.pf, def.key, def.decl.Body, domID, accControls, visited, 0)
}

func singleDirectCallInStmts(stmts []ast.Stmt) *ast.CallExpr {
	if len(stmts) != 1 {
		return nil
	}
	switch s := stmts[0].(type) {
	case *ast.ExprStmt:
		c, _ := unwrapParens(s.X).(*ast.CallExpr)
		return c
	case *ast.ReturnStmt:
		if len(s.Results) >= 1 {
			c, _ := unwrapParens(s.Results[0]).(*ast.CallExpr)
			return c
		}
	}
	return nil
}

func hasNestedCallOrMultiResult(body []ast.Stmt, call *ast.CallExpr) bool {
	if len(body) == 1 {
		if ret, ok := body[0].(*ast.ReturnStmt); ok && len(ret.Results) > 1 {
			for _, extra := range ret.Results[1:] {
				var hasCall bool
				ast.Inspect(extra, func(n ast.Node) bool {
					if _, ok := n.(*ast.CallExpr); ok {
						hasCall = true
						return false
					}
					return true
				})
				if hasCall {
					return true
				}
			}
		}
	}
	for _, arg := range call.Args {
		var nested bool
		ast.Inspect(arg, func(n ast.Node) bool {
			if _, ok := n.(*ast.CallExpr); ok {
				nested = true
				return false
			}
			return true
		})
		if nested {
			return true
		}
	}
	return false
}

// extractCLISwitchCommands extracts subcommand surfaces from `switch os.Args` (and `flag.Args`/`flag.Arg`)
