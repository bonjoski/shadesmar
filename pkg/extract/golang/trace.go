package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func (gb *graphBuilder) connectChain(entryID, targetID string, mws []middlewareRef, targetControls []string) []string {
	var acc []string
	prevID := entryID
	for _, mw := range mws {
		acc = append(acc, mw.controls...)
		scopedID := mw.id + "@" + entryID
		gb.addNode(graph.Node{
			ID:        scopedID,
			Layer:     graph.LayerMiddleware,
			Kind:      "middleware",
			Name:      mw.name,
			File:      mw.file,
			StartLine: mw.line,
			EndLine:   mw.line,
			Controls:  mw.controls,
		})
		gb.addEdge(graph.Edge{
			From:     prevID,
			To:       scopedID,
			Kind:     graph.EdgeRoutesTo,
			Controls: mw.controls,
		})
		prevID = scopedID
	}
	acc = append(acc, targetControls...)
	edgeKind := graph.EdgeRoutesTo
	if len(mws) > 0 {
		edgeKind = graph.EdgeGuards
	}
	gb.addEdge(graph.Edge{
		From:     prevID,
		To:       targetID,
		Kind:     edgeKind,
		Controls: acc,
	})
	return acc
}

func (gb *graphBuilder) collectInlineControls(pf *parsedFile, body *ast.BlockStmt) []string {
	if body == nil {
		return nil
	}
	var controls []string
	ast.Inspect(body, func(n ast.Node) bool {
		if x, ok := n.(*ast.CallExpr); ok {
			pkgPath, recvType, sel := gb.resolveCallSignature(pf, x)
			sym := sel
			if pkgPath != "" {
				sym = pkgPath + "." + sel
			}
			if recvType != "" {
				sym = recvType + "." + sel
			}
			controls = append(controls, filterDomainControls(classifyControl(sym, gb.cfg))...)
		}
		return true
	})
	return controls
}

func (gb *graphBuilder) enclosingFuncKey(pf *parsedFile, pos token.Pos) string {
	if pf == nil || !pos.IsValid() {
		return ""
	}
	for _, decl := range pf.file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name == nil {
			continue
		}
		if pos >= fd.Pos() && pos <= fd.End() {
			return makeFuncKey(pf.pkgPath, receiverTypeName(fd.Recv), fd.Name.Name)
		}
	}
	return ""
}

func (gb *graphBuilder) traceBlock(pf *parsedFile, ownerKey string, body *ast.BlockStmt, callerID string, inheritedControls []string, visited map[string]bool, depth int) {
	if body == nil || depth > maxCallDepth {
		return
	}
	if ownerKey == "" {
		ownerKey = gb.enclosingFuncKey(pf, body.Pos())
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			gb.recordTLSConfigSink(pf, body, x, callerID, inheritedControls)
		case *ast.CallExpr:
			gb.traceCallExpr(pf, ownerKey, x, callerID, inheritedControls, visited, depth)
		}
		return true
	})
}

func (gb *graphBuilder) recordTLSConfigSink(pf *parsedFile, body *ast.BlockStmt, x *ast.CompositeLit, callerID string, inheritedControls []string) {
	badges, insecure, isTLS := gb.inspectTLSConfigLiteral(pf, body, x)
	if !isTLS {
		return
	}
	line := pf.fset.Position(x.Pos()).Line
	sinkID := fmt.Sprintf("sink:tls:tls.Config:%s:%d", pf.relPath, line)
	var meta map[string]string
	if insecure {
		meta = map[string]string{"insecure_skip_verify": "true"}
	}
	gb.addNode(graph.Node{
		ID:        sinkID,
		Layer:     graph.LayerSink,
		Kind:      "sink",
		SinkClass: graph.SinkTLS,
		Name:      "tls.Config",
		File:      pf.relPath,
		StartLine: line,
		EndLine:   line,
		Controls:  badges,
		Metadata:  meta,
	})
	allControls := append([]string(nil), inheritedControls...)
	allControls = append(allControls, badges...)
	gb.addEdge(graph.Edge{
		From:          callerID,
		To:            sinkID,
		Kind:          graph.EdgeReadsWrites,
		Controls:      allControls,
		UnguardedRisk: insecure || len(allControls) == 0,
	})
}

func (gb *graphBuilder) traceCallExpr(pf *parsedFile, ownerKey string, x *ast.CallExpr, callerID string, inheritedControls []string, visited map[string]bool, depth int) {
	pkgPath, recvType, sel := gb.resolveCallSignatureInScope(pf, ownerKey, x)
	if isNoisePackage(pkgPath) {
		return
	}
	if recvType == "" && pkgPath == "os" && sel == "OpenRoot" {
		line := pf.fset.Position(x.Pos()).Line
		ctrlID := fmt.Sprintf("control:open_root:%s:%d", pf.relPath, line)
		gb.addNode(graph.Node{
			ID:        ctrlID,
			Layer:     graph.LayerMiddleware,
			Kind:      "control",
			Name:      "os.OpenRoot",
			File:      pf.relPath,
			StartLine: line,
			EndLine:   line,
			Controls:  []string{"open_root"},
		})
		gb.addEdge(graph.Edge{
			From:     callerID,
			To:       ctrlID,
			Kind:     graph.EdgeCalls,
			Controls: []string{"open_root"},
		})
		return
	}
	var firstLit string
	var hasFirstLit bool
	if len(x.Args) > 0 {
		firstLit, hasFirstLit = stringLitValue(x.Args[0])
	}
	if sinkClass, sinkBadges, ok := classifySink(pkgPath, recvType, sel, firstLit, hasFirstLit, gb.cfg); ok {
		line := pf.fset.Position(x.Pos()).Line
		sinkLabel := sel
		if recvType != "" {
			sinkLabel = recvType + "." + sel
		} else if pkgPath != "" {
			sinkLabel = pkgPath + "." + sel
		}
		sinkID := fmt.Sprintf("sink:%s:%s:%s:%d", sinkClass, sinkLabel, pf.relPath, line)
		gb.addNode(graph.Node{
			ID:        sinkID,
			Layer:     graph.LayerSink,
			Kind:      "sink",
			SinkClass: sinkClass,
			Name:      sinkLabel,
			File:      pf.relPath,
			StartLine: line,
			EndLine:   line,
			Controls:  sinkBadges,
			Metadata:  classifySinkMetadata(pkgPath, recvType, sel),
		})
		allControls := append([]string(nil), inheritedControls...)
		allControls = append(allControls, sinkBadges...)
		gb.addEdge(graph.Edge{
			From:          callerID,
			To:            sinkID,
			Kind:          graph.EdgeReadsWrites,
			Controls:      allControls,
			UnguardedRisk: len(allControls) == 0,
		})
		return
	}

	if callee := gb.resolveCallToFuncDefInScope(pf, ownerKey, x); callee != nil {
		calleeID := "domain:" + callee.key
		calleeControls := append(filterDomainControls(classifyControl(callee.name, gb.cfg)), gb.collectInlineControls(callee.pf, callee.decl.Body)...)
		gb.addNode(graph.Node{
			ID:        calleeID,
			Layer:     graph.LayerDomain,
			Kind:      "func",
			Name:      callee.key,
			File:      callee.pf.relPath,
			StartLine: callee.startLine,
			EndLine:   callee.endLine,
			Controls:  calleeControls,
		})
		merged := append([]string(nil), inheritedControls...)
		merged = append(merged, calleeControls...)
		gb.addEdge(graph.Edge{
			From:     callerID,
			To:       calleeID,
			Kind:     graph.EdgeCalls,
			Controls: merged,
		})
		visitKey := traceVisitKey(callee.key, len(merged) == 0)
		if !visited[visitKey] {
			visited[visitKey] = true
			gb.traceBlock(callee.pf, callee.key, callee.decl.Body, calleeID, merged, visited, depth+1)
		}
	}
}

func filterDomainControls(badges []string) []string {
	if len(badges) == 0 {
		return nil
	}
	var out []string
	for _, b := range badges {
		if b != "open_root" && b != "tls_strict" {
			out = append(out, b)
		}
	}
	return out
}

func isValidGoType(t types.Type) bool {
	if t == nil {
		return false
	}
	if b, ok := t.(*types.Basic); ok && b.Kind() == types.Invalid {
		return false
	}
	return !strings.Contains(t.String(), "invalid type")
}

func (gb *graphBuilder) resolveCallSignature(pf *parsedFile, call *ast.CallExpr) (pkgPath, recvType, sel string) {
	return gb.resolveCallSignatureInScope(pf, "", call)
}

func (gb *graphBuilder) resolveCallSignatureInScope(pf *parsedFile, ownerKey string, call *ast.CallExpr) (pkgPath, recvType, sel string) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		sel = fn.Name
		if pf.types != nil {
			if obj := pf.types.Uses[fn]; obj != nil && obj.Pkg() != nil && isValidGoType(obj.Type()) {
				pkgPath = obj.Pkg().Path()
			}
		}
		if pkgPath == "" {
			pkgPath = pf.pkgPath
		}
	case *ast.SelectorExpr:
		sel = fn.Sel.Name
		if pf.types != nil {
			if obj := pf.types.Uses[fn.Sel]; obj != nil && isValidGoType(obj.Type()) {
				if fnObj, ok := obj.(*types.Func); ok {
					sig, _ := fnObj.Type().(*types.Signature)
					if sig != nil && sig.Recv() != nil && isValidGoType(sig.Recv().Type()) {
						recvType = sig.Recv().Type().String()
					}
				}
				if obj.Pkg() != nil {
					pkgPath = obj.Pkg().Path()
				}
			}
			if recvType == "" {
				if tv, ok := pf.types.Types[fn.X]; ok && isValidGoType(tv.Type) {
					recvType = tv.Type.String()
				}
			}
		}
		if id, ok := fn.X.(*ast.Ident); ok {
			if impPath, exists := pf.imports[id.Name]; exists && pkgPath == "" {
				pkgPath = impPath
			}
			if recvType == "" && pkgPath == "" && pf.astVarTypes != nil {
				if ownerKey != "" {
					recvType = pf.astVarTypes[ownerKey+"|"+id.Name]
				}
				if recvType == "" {
					recvType = pf.astVarTypes["|"+id.Name]
				}
			}
			if recvType == "" && pkgPath == "" {
				recvType = id.Name
			}
		} else if recvType == "" && pkgPath == "" {
			if hint := resolveASTValueExprType(pf, fn.X); hint != "" {
				recvType = hint
			}
		}
	}
	return pkgPath, recvType, sel
}

func (gb *graphBuilder) resolveCallToFuncDef(pf *parsedFile, call *ast.CallExpr) *funcDef {
	return gb.resolveCallToFuncDefInScope(pf, "", call)
}

func (gb *graphBuilder) resolveCallToFuncDefInScope(pf *parsedFile, ownerKey string, call *ast.CallExpr) *funcDef {
	if selExpr, ok := call.Fun.(*ast.SelectorExpr); ok {
		pkgPath, recvType, sel := gb.resolveCallSignatureInScope(pf, ownerKey, call)
		cleanRecv := stripPkgFromType(recvType)
		if pkgPath != "" {
			if def := gb.funcsByKey[makeFuncKey(pkgPath, cleanRecv, sel)]; def != nil {
				return def
			}
		}
		// If AST var type gave us e.g. "*example.com/app/db.Store", extract package prefix too.
		if recvType != "" {
			if recvPkg := pkgFromASTType(recvType); recvPkg != "" {
				if def := gb.funcsByKey[makeFuncKey(recvPkg, cleanRecv, sel)]; def != nil {
					return def
				}
			}
		}
		short := makeFuncKey("", cleanRecv, sel)
		if defs := gb.funcsByShort[short]; len(defs) == 1 {
			return defs[0]
		}
		if defs := gb.funcsByShort[sel]; len(defs) == 1 {
			return defs[0]
		}
		// Fallback for same-package selector where recvType wasn't resolved.
		if pf.pkgPath != "" {
			if def := gb.funcsByKey[makeFuncKey(pf.pkgPath, cleanRecv, sel)]; def != nil {
				return def
			}
		}
		_ = selExpr
		return nil
	}
	return gb.resolveExprToFuncDef(pf, call.Fun)
}

func pkgFromASTType(t string) string {
	t = strings.TrimPrefix(t, "*")
	if idx := strings.LastIndex(t, "."); idx > 0 {
		return t[:idx]
	}
	return ""
}

func (gb *graphBuilder) resolveExprToFuncDef(pf *parsedFile, expr ast.Expr) *funcDef {
	switch x := expr.(type) {
	case *ast.Ident:
		if def := gb.funcsByKey[makeFuncKey(pf.pkgPath, "", x.Name)]; def != nil {
			return def
		}
		if defs := gb.funcsByShort[x.Name]; len(defs) == 1 {
			return defs[0]
		}
	case *ast.SelectorExpr:
		pkgPath, recvType, sel := gb.resolveCallSignature(pf, &ast.CallExpr{Fun: x})
		cleanRecv := stripPkgFromType(recvType)
		if pkgPath != "" {
			if def := gb.funcsByKey[makeFuncKey(pkgPath, cleanRecv, sel)]; def != nil {
				return def
			}
		}
		short := makeFuncKey("", cleanRecv, sel)
		if defs := gb.funcsByShort[short]; len(defs) == 1 {
			return defs[0]
		}
		if defs := gb.funcsByShort[sel]; len(defs) == 1 {
			return defs[0]
		}
	}
	return nil
}

func traceVisitKey(funcKey string, unguarded bool) string {
	if unguarded {
		return funcKey + "|unguarded"
	}
	return funcKey + "|guarded"
}

func (gb *graphBuilder) inferExprType(pf *parsedFile, expr ast.Expr) (pkgPath, typeName string) {
	if pf.types != nil {
		if tv, ok := pf.types.Types[expr]; ok && isValidGoType(tv.Type) {
			t := tv.Type
			for {
				ptr, ok := t.(*types.Pointer)
				if !ok {
					break
				}
				t = ptr.Elem()
			}
			if named, ok := t.(*types.Named); ok && named.Obj() != nil {
				if named.Obj().Pkg() != nil {
					pkgPath = named.Obj().Pkg().Path()
				}
				return pkgPath, named.Obj().Name()
			}
			return "", stripPkgFromType(tv.Type.String())
		}
	}
	switch x := expr.(type) {
	case *ast.UnaryExpr:
		return gb.inferExprType(pf, x.X)
	case *ast.CompositeLit:
		return pf.pkgPath, exprTypeName(x.Type)
	}
	return "", ""
}

func stripPkgFromType(t string) string {
	t = strings.TrimPrefix(t, "*")
	if idx := strings.LastIndex(t, "."); idx >= 0 {
		return t[idx+1:]
	}
	return t
}

func (gb *graphBuilder) result() *extract.Result {
	nodes := make([]graph.Node, 0, len(gb.nodesMap))
	for _, n := range gb.nodesMap {
		nodes = append(nodes, n)
	}
	edges := make([]graph.Edge, 0, len(gb.edgesMap))
	for _, e := range gb.edgesMap {
		if _, ok := gb.nodesMap[e.From]; !ok {
			continue
		}
		if _, ok := gb.nodesMap[e.To]; !ok {
			continue
		}
		edges = append(edges, e)
	}
	return &extract.Result{
		Nodes:    nodes,
		Edges:    edges,
		Warnings: gb.warnings,
	}
}

func stringLitValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func exprName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		left := exprName(x.X)
		if left != "" {
			return left + "." + x.Sel.Name
		}
		return x.Sel.Name
	default:
		return ""
	}
}

func joinRoutePrefix(prefix, suffix string) string {
	if prefix == "" {
		return suffix
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(suffix, "/")
}
