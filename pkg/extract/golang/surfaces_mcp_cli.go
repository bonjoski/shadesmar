package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

const (
	maxMCPDispatchDepth = 4
	maxSwitchDepth      = 4
)

type mapEntrySite struct {
	pf      *parsedFile
	key     string
	valExpr ast.Expr
	line    int
}

type mcpAnchor struct {
	pf          *parsedFile
	ownerKey    string
	stmts       []ast.Stmt
	preControls []string
}

type mcpToolDispatch struct {
	entryID     string
	toolName    string
	pf          *parsedFile
	line        int
	preControls []string
	linkFn      func(effectiveControls []string)
}

func (gb *graphBuilder) extractJSONRPCMCPTools() {
	mapEntries := gb.collectAllMapEntries()

	var anchors []mcpAnchor
	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				gb.collectMapToolsCallTargets(pf, d, nil, &anchors)
			case *ast.FuncDecl:
				if d.Body == nil || d.Name == nil {
					continue
				}
				ownerKey := makeFuncKey(pf.pkgPath, receiverTypeName(d.Recv), d.Name.Name)
				gb.collectToolsCallAnchors(pf, ownerKey, d.Body.List, nil, &anchors)
			}
		}
	}

	var dispatches []mcpToolDispatch
	for _, anc := range anchors {
		visitedFuncs := map[string]bool{}
		if anc.ownerKey != "" {
			visitedFuncs[anc.ownerKey] = true
		}
		anchorSeen := make(map[string]bool)
		gb.scanToolsCallStmts(anc.pf, anc.ownerKey, anc.stmts, anc.preControls, 0, visitedFuncs, mapEntries, anchorSeen, &dispatches)
	}

	// Group dispatches by entryID and fail closed by intersecting pre-dispatch controls across all callers.
	byEntry := make(map[string][]mcpToolDispatch)
	var order []string
	for _, d := range dispatches {
		if _, exists := byEntry[d.entryID]; !exists {
			order = append(order, d.entryID)
		}
		byEntry[d.entryID] = append(byEntry[d.entryID], d)
	}
	for _, entryID := range order {
		group := byEntry[entryID]
		controlSets := make([][]string, len(group))
		for i, d := range group {
			controlSets[i] = d.preControls
		}
		effectiveControls := intersectStringSets(controlSets)
		first := group[0]
		gb.addNode(graph.Node{
			ID:            entryID,
			Layer:         graph.LayerSurface,
			Kind:          "mcp_tool",
			TrustBoundary: graph.TrustBoundaryMCPTool,
			Name:          first.toolName,
			File:          first.pf.relPath,
			StartLine:     first.line,
			EndLine:       first.line,
			Controls:      effectiveControls,
		})
		if first.linkFn != nil {
			first.linkFn(effectiveControls)
		}
	}
}

func intersectStringSets(sets [][]string) []string {
	if len(sets) == 0 {
		return nil
	}
	if len(sets) == 1 {
		return dedupControls(sets[0])
	}
	common := make(map[string]bool, len(sets[0]))
	for _, c := range sets[0] {
		if c != "" {
			common[c] = true
		}
	}
	for _, s := range sets[1:] {
		cur := make(map[string]bool, len(s))
		for _, c := range s {
			cur[c] = true
		}
		for c := range common {
			if !cur[c] {
				delete(common, c)
			}
		}
	}
	if len(common) == 0 {
		return nil
	}
	out := make([]string, 0, len(common))
	for c := range common {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

func (gb *graphBuilder) collectToolsCallAnchors(pf *parsedFile, ownerKey string, stmts []ast.Stmt, outerControls []string, out *[]mcpAnchor) {
	preControls := append([]string(nil), outerControls...)
	for i, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.BlockStmt:
			gb.collectToolsCallAnchors(pf, ownerKey, s.List, preControls, out)
		case *ast.SwitchStmt:
			if s.Body != nil {
				for _, bs := range s.Body.List {
					cc, ok := bs.(*ast.CaseClause)
					if !ok {
						continue
					}
					if hasStringLiteral(cc.List, "tools/call") {
						*out = append(*out, mcpAnchor{
							pf:          pf,
							ownerKey:    ownerKey,
							stmts:       cc.Body,
							preControls: dedupControls(preControls),
						})
					} else {
						gb.collectToolsCallAnchors(pf, ownerKey, cc.Body, preControls, out)
					}
				}
			}
		case *ast.IfStmt:
			if isEqualityWithLiteral(s.Cond, token.EQL, "tools/call") && s.Body != nil {
				*out = append(*out, mcpAnchor{
					pf:          pf,
					ownerKey:    ownerKey,
					stmts:       s.Body.List,
					preControls: dedupControls(preControls),
				})
			} else if isEqualityWithLiteral(s.Cond, token.NEQ, "tools/call") && blockAlwaysReturns(s.Body) && s.Else == nil {
				if i+1 < len(stmts) {
					*out = append(*out, mcpAnchor{
						pf:          pf,
						ownerKey:    ownerKey,
						stmts:       stmts[i+1:],
						preControls: dedupControls(preControls),
					})
				}
			}
			if s.Body != nil {
				gb.collectToolsCallAnchors(pf, ownerKey, s.Body.List, preControls, out)
			}
			if elseBlk, ok := s.Else.(*ast.BlockStmt); ok {
				gb.collectToolsCallAnchors(pf, ownerKey, elseBlk.List, preControls, out)
			} else if elseIf, ok := s.Else.(*ast.IfStmt); ok {
				gb.collectToolsCallAnchors(pf, ownerKey, []ast.Stmt{elseIf}, preControls, out)
			}
		case *ast.ForStmt:
			if s.Body != nil {
				gb.collectToolsCallAnchors(pf, ownerKey, s.Body.List, preControls, out)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				gb.collectToolsCallAnchors(pf, ownerKey, s.Body.List, preControls, out)
			}
		case *ast.AssignStmt, *ast.DeclStmt, *ast.ExprStmt, *ast.ReturnStmt:
			gb.collectMapToolsCallTargets(pf, stmt, preControls, out)
		}
		preControls = append(preControls, gb.collectGuardStmtControls(pf, stmt)...)
	}
}

func (gb *graphBuilder) collectMapToolsCallTargets(pf *parsedFile, node ast.Node, preControls []string, out *[]mcpAnchor) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			if s, ok := stringLitValue(x.Key); ok && s == "tools/call" {
				gb.appendHandlerExprAnchor(pf, x.Value, preControls, out)
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				idx, ok := lhs.(*ast.IndexExpr)
				if !ok || i >= len(x.Rhs) {
					continue
				}
				if s, ok := stringLitValue(idx.Index); ok && s == "tools/call" {
					gb.appendHandlerExprAnchor(pf, x.Rhs[i], preControls, out)
				}
			}
		}
		return true
	})
}

func (gb *graphBuilder) appendHandlerExprAnchor(pf *parsedFile, expr ast.Expr, preControls []string, out *[]mcpAnchor) {
	expr = unwrapParens(expr)
	if fl, ok := expr.(*ast.FuncLit); ok && fl.Body != nil {
		*out = append(*out, mcpAnchor{
			pf:          pf,
			stmts:       fl.Body.List,
			preControls: dedupControls(preControls),
		})
		return
	}
	if def := gb.resolveExprToFuncDef(pf, expr); def != nil && def.decl.Body != nil {
		*out = append(*out, mcpAnchor{
			pf:          def.pf,
			ownerKey:    def.key,
			stmts:       def.decl.Body.List,
			preControls: dedupControls(preControls),
		})
	}
}

func (gb *graphBuilder) scanToolsCallStmts(
	pf *parsedFile,
	ownerKey string,
	stmts []ast.Stmt,
	preControls []string,
	depth int,
	visitedFuncs map[string]bool,
	mapEntries map[string][]mapEntrySite,
	anchorSeen map[string]bool,
	out *[]mcpToolDispatch,
) bool {
	if depth > maxMCPDispatchDepth || len(stmts) == 0 {
		return false
	}

	localPre := append([]string(nil), preControls...)
	foundAny := false

	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.BlockStmt:
			if gb.scanToolsCallStmts(pf, ownerKey, s.List, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
				foundAny = true
			}
		case *ast.IfStmt:
			if s.Init != nil {
				if gb.scanToolsCallStmts(pf, ownerKey, []ast.Stmt{s.Init}, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
					foundAny = true
				}
			}
			if s.Body != nil {
				if gb.scanToolsCallStmts(pf, ownerKey, s.Body.List, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
					foundAny = true
				}
			}
			if elseBlk, ok := s.Else.(*ast.BlockStmt); ok {
				if gb.scanToolsCallStmts(pf, ownerKey, elseBlk.List, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
					foundAny = true
				}
			} else if elseIf, ok := s.Else.(*ast.IfStmt); ok {
				if gb.scanToolsCallStmts(pf, ownerKey, []ast.Stmt{elseIf}, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
					foundAny = true
				}
			}
		case *ast.SwitchStmt:
			if s.Init != nil {
				if gb.scanToolsCallStmts(pf, ownerKey, []ast.Stmt{s.Init}, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
					foundAny = true
				}
			}
			if gb.tryExtractMCPToolSwitch(pf, s, localPre, depth, anchorSeen, out) {
				foundAny = true
				continue
			}
			if s.Body != nil {
				for _, bs := range s.Body.List {
					if cc, ok := bs.(*ast.CaseClause); ok {
						if gb.scanToolsCallStmts(pf, ownerKey, cc.Body, localPre, depth, visitedFuncs, mapEntries, anchorSeen, out) {
							foundAny = true
						}
					}
				}
			}
		default:
			if gb.tryExtractMCPToolMapLookup(pf, ownerKey, stmt, localPre, mapEntries, anchorSeen, out) {
				foundAny = true
			}
			var calls []*ast.CallExpr
			ast.Inspect(stmt, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					calls = append(calls, c)
				}
				return true
			})
			for _, c := range calls {
				pkgPath, _, _ := gb.resolveCallSignature(pf, c)
				if isNoisePackage(pkgPath) || pkgPath == "encoding/json" {
					continue
				}
				callee := gb.resolveCallToFuncDef(pf, c)
				if callee == nil || callee.decl.Body == nil || visitedFuncs[callee.key] {
					continue
				}
				if depth+1 > maxMCPDispatchDepth {
					continue
				}
				visitedFuncs[callee.key] = true
				ok := gb.scanToolsCallStmts(callee.pf, callee.key, callee.decl.Body.List, localPre, depth+1, visitedFuncs, mapEntries, anchorSeen, out)
				delete(visitedFuncs, callee.key)
				if ok {
					foundAny = true
				}
			}
		}
		localPre = append(localPre, gb.collectGuardStmtControls(pf, stmt)...)
	}
	return foundAny
}

func (gb *graphBuilder) tryExtractMCPToolSwitch(pf *parsedFile, sw *ast.SwitchStmt, preControls []string, depth int, anchorSeen map[string]bool, out *[]mcpToolDispatch) bool {
	if sw == nil || sw.Body == nil || sw.Tag == nil {
		return false
	}
	if isRejectedSwitchTag(sw.Tag) {
		return false
	}

	var toolCases []struct {
		names []string
		cc    *ast.CaseClause
	}
	var anyCaseHasAction bool
	for _, bs := range sw.Body.List {
		cc, ok := bs.(*ast.CaseClause)
		if !ok || len(cc.List) == 0 {
			continue
		}
		var names []string
		for _, expr := range cc.List {
			lit, ok := stringLitValue(expr)
			if !ok {
				continue
			}
			lit = strings.TrimSpace(lit)
			if lit == "" {
				continue
			}
			if isJSONRPCLifecycleMethod(lit) || isHTTPMethodLiteral(lit) {
				return false
			}
			names = append(names, lit)
		}
		if len(names) > 0 {
			if caseBodyHasExecutableStmt(cc.Body) {
				anyCaseHasAction = true
			}
			toolCases = append(toolCases, struct {
				names []string
				cc    *ast.CaseClause
			}{names: names, cc: cc})
		}
	}
	if len(toolCases) == 0 {
		return false
	}

	if !looksLikeMCPToolSwitchTag(sw.Tag) {
		if depth > 0 || !isSimpleTagIdentOrSel(sw.Tag) || !anyCaseHasAction {
			return false
		}
	}

	controls := dedupControls(preControls)
	ctrlKey := strings.Join(controls, ",")
	for _, tc := range toolCases {
		line := pf.fset.Position(tc.cc.Pos()).Line
		ccBody := tc.cc.Body
		for _, toolName := range tc.names {
			emitKey := fmt.Sprintf("%s|%s|%d|%s", toolName, pf.relPath, line, ctrlKey)
			if anchorSeen[emitKey] {
				continue
			}
			anchorSeen[emitKey] = true
			entryID := fmt.Sprintf("surface:mcp:%s:%s:%d", toolName, pf.relPath, line)
			tName := toolName
			*out = append(*out, mcpToolDispatch{
				entryID:     entryID,
				toolName:    tName,
				pf:          pf,
				line:        line,
				preControls: controls,
				linkFn: func(effectiveControls []string) {
					gb.linkCaseBodyTarget(entryID, pf, ccBody, line, effectiveControls)
				},
			})
		}
	}
	return true
}

func (gb *graphBuilder) tryExtractMCPToolMapLookup(
	pf *parsedFile,
	ownerKey string,
	stmt ast.Stmt,
	preControls []string,
	mapEntries map[string][]mapEntrySite,
	anchorSeen map[string]bool,
	out *[]mcpToolDispatch,
) bool {
	var found bool
	controls := dedupControls(preControls)

	ast.Inspect(stmt, func(n ast.Node) bool {
		idx, ok := n.(*ast.IndexExpr)
		if !ok {
			return true
		}
		if _, isLit := stringLitValue(idx.Index); isLit {
			return true
		}
		if !gb.isStringKeyedMapExpr(pf, idx.X) {
			return true
		}
		targetID := gb.exprTargetVarID(pf, ownerKey, idx.X)
		entries := mapEntries[targetID]
		if len(entries) == 0 {
			if sel, ok := unwrapParens(idx.X).(*ast.SelectorExpr); ok && sel.Sel != nil {
				entries = mapEntries[fmt.Sprintf("fieldfallback:%s:%s", pf.pkgPath, sel.Sel.Name)]
			}
		}
		if len(entries) == 0 {
			return true
		}

		// Filter to handler-backed map entries only (reject non-handler alias/metadata maps).
		var validEntries []struct {
			ent         mapEntrySite
			toolName    string
			handlerExpr ast.Expr
		}
		for _, ent := range entries {
			toolName := strings.TrimSpace(ent.key)
			if toolName == "" || isJSONRPCLifecycleMethod(toolName) || isHTTPMethodLiteral(toolName) {
				continue
			}
			handlerExpr := unwrapToolHandlerExpr(ent.valExpr)
			if handlerExpr == nil {
				continue
			}
			if _, isLit := unwrapParens(handlerExpr).(*ast.BasicLit); isLit {
				continue
			}
			if _, isFL := unwrapParens(handlerExpr).(*ast.FuncLit); !isFL && gb.resolveExprToFuncDef(ent.pf, handlerExpr) == nil {
				continue
			}
			validEntries = append(validEntries, struct {
				ent         mapEntrySite
				toolName    string
				handlerExpr ast.Expr
			}{ent: ent, toolName: toolName, handlerExpr: handlerExpr})
		}
		if len(validEntries) == 0 {
			return true
		}

		ctrlKey := strings.Join(controls, ",")
		for _, ve := range validEntries {
			ent := ve.ent
			emitKey := fmt.Sprintf("%s|%s|%d|%s", ve.toolName, ent.pf.relPath, ent.line, ctrlKey)
			if anchorSeen[emitKey] {
				continue
			}
			anchorSeen[emitKey] = true
			found = true

			entryID := fmt.Sprintf("surface:mcp:%s:%s:%d", ve.toolName, ent.pf.relPath, ent.line)
			hExpr := ve.handlerExpr
			*out = append(*out, mcpToolDispatch{
				entryID:     entryID,
				toolName:    ve.toolName,
				pf:          ent.pf,
				line:        ent.line,
				preControls: controls,
				linkFn: func(effectiveControls []string) {
					if fl, ok := unwrapParens(hExpr).(*ast.FuncLit); ok {
						gb.linkFuncLitWithControls(entryID, ent.pf, fl, effectiveControls)
					} else if def := gb.resolveExprToFuncDef(ent.pf, hExpr); def != nil {
						gb.linkDefWithControls(entryID, def, effectiveControls)
					}
				},
			})
		}
		return true
	})
	return found
}

func (gb *graphBuilder) isStringKeyedMapExpr(pf *parsedFile, expr ast.Expr) bool {
	if pf.types != nil {
		if tv, ok := pf.types.Types[expr]; ok && isValidGoType(tv.Type) {
			m, ok := types.Unalias(tv.Type).(*types.Map)
			if !ok {
				return false
			}
			basic, ok := types.Unalias(m.Key()).(*types.Basic)
			return ok && basic.Kind() == types.String
		}
	}
	return true
}

func (gb *graphBuilder) collectAllMapEntries() map[string][]mapEntrySite {
	out := make(map[string][]mapEntrySite)

	recordLit := func(pf *parsedFile, targetID string, rhs ast.Expr) {
		if targetID == "" || rhs == nil {
			return
		}
		rhs = unwrapParens(rhs)
		if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
			rhs = u.X
		}
		lit, ok := rhs.(*ast.CompositeLit)
		if !ok {
			return
		}
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := stringLitValue(kv.Key)
			if !ok || strings.TrimSpace(k) == "" {
				continue
			}
			out[targetID] = append(out[targetID], mapEntrySite{
				pf:      pf,
				key:     k,
				valExpr: kv.Value,
				line:    pf.fset.Position(kv.Pos()).Line,
			})
		}
	}

	inspectCompositeFields := func(pf *parsedFile, ownerKey string, node ast.Node) {
		ast.Inspect(node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				for _, elt := range x.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if fieldID := gb.exprTargetVarID(pf, ownerKey, kv.Key); fieldID != "" {
						recordLit(pf, fieldID, kv.Value)
					}
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name != "" {
						recordLit(pf, fmt.Sprintf("fieldfallback:%s:%s", pf.pkgPath, id.Name), kv.Value)
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if i >= len(x.Rhs) {
						continue
					}
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						if k, ok := stringLitValue(idx.Index); ok && strings.TrimSpace(k) != "" {
							entry := mapEntrySite{
								pf:      pf,
								key:     k,
								valExpr: x.Rhs[i],
								line:    pf.fset.Position(x.Pos()).Line,
							}
							if targetID := gb.exprTargetVarID(pf, ownerKey, idx.X); targetID != "" {
								out[targetID] = append(out[targetID], entry)
							}
							if sel, ok := unwrapParens(idx.X).(*ast.SelectorExpr); ok && sel.Sel != nil {
								fb := fmt.Sprintf("fieldfallback:%s:%s", pf.pkgPath, sel.Sel.Name)
								out[fb] = append(out[fb], entry)
							}
						}
						continue
					}
					if targetID := gb.exprTargetVarID(pf, ownerKey, lhs); targetID != "" {
						recordLit(pf, targetID, x.Rhs[i])
					}
				}
			case *ast.ValueSpec:
				for i, name := range x.Names {
					if name == nil || name.Name == "_" || i >= len(x.Values) {
						continue
					}
					if targetID := gb.exprTargetVarID(pf, ownerKey, name); targetID != "" {
						recordLit(pf, targetID, x.Values[i])
					}
				}
			}
			return true
		})
	}

	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				inspectCompositeFields(pf, "", d)
			case *ast.FuncDecl:
				if d.Body == nil || d.Name == nil {
					continue
				}
				ownerKey := makeFuncKey(pf.pkgPath, receiverTypeName(d.Recv), d.Name.Name)
				inspectCompositeFields(pf, ownerKey, d.Body)
			}
		}
	}
	return out
}

func unwrapToolHandlerExpr(expr ast.Expr) ast.Expr {
	expr = unwrapParens(expr)
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return expr
	}
	preferred := map[string]bool{
		"Handler": true, "Fn": true, "Func": true, "Run": true, "RunE": true, "Exec": true, "Callback": true,
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && preferred[id.Name] {
			return kv.Value
		}
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if _, isFL := unwrapParens(kv.Value).(*ast.FuncLit); isFL {
				return kv.Value
			}
		}
	}
	return nil
}

func looksLikeMCPToolSwitchTag(tag ast.Expr) bool {
	for {
		tag = unwrapParens(tag)
		switch x := tag.(type) {
		case *ast.TypeAssertExpr:
			tag = x.X
			continue
		case *ast.CallExpr:
			if len(x.Args) == 1 {
				tag = x.Args[0]
				continue
			}
		}
		break
	}
	if idx, ok := tag.(*ast.IndexExpr); ok {
		if k, ok := stringLitValue(idx.Index); ok {
			lowerKey := strings.ToLower(k)
			for _, tok := range []string{"name", "tool", "op", "action", "cmd", "key"} {
				if strings.Contains(lowerKey, tok) {
					return true
				}
			}
		}
	}
	name := strings.ToLower(exprName(tag))
	if name == "" {
		return false
	}
	for _, tok := range []string{"name", "tool", "op", "action", "cmd", "key"} {
		if strings.Contains(name, tok) {
			return true
		}
	}
	return false
}

func isSimpleTagIdentOrSel(tag ast.Expr) bool {
	tag = unwrapParens(tag)
	switch tag.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		return exprName(tag) != ""
	default:
		return false
	}
}

func caseBodyHasExecutableStmt(body []ast.Stmt) bool {
	for _, st := range body {
		switch s := st.(type) {
		case *ast.ExprStmt, *ast.AssignStmt, *ast.GoStmt, *ast.DeferStmt:
			return true
		case *ast.ReturnStmt:
			if len(s.Results) > 0 {
				return true
			}
		}
	}
	return false
}

func isRejectedSwitchTag(tag ast.Expr) bool {
	tag = unwrapParens(tag)
	if call, ok := tag.(*ast.CallExpr); ok {
		// Reject method/function call expressions like r.Header.Get("Content-Type") unless single-arg normalizer.
		if len(call.Args) != 1 || exprName(call.Args[0]) == "" {
			return true
		}
		tag = call.Args[0]
	}
	name := strings.ToLower(exprName(tag))
	for _, bad := range []string{".format", "format", ".mode", "mode", ".env", "env", "err", "status"} {
		if name == bad || strings.HasSuffix(name, bad) {
			return true
		}
	}
	return false
}

func isJSONRPCLifecycleMethod(s string) bool {
	switch s {
	case "initialize", "initialized", "ping",
		"notifications/initialized", "notifications/cancelled",
		"tools/list", "tools/call",
		"resources/list", "resources/read", "resources/templates/list",
		"prompts/list", "prompts/get",
		"logging/setLevel", "completion/complete":
		return true
	default:
		return false
	}
}

func isHTTPMethodLiteral(s string) bool {
	switch s {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

func hasStringLiteral(list []ast.Expr, want string) bool {
	for _, e := range list {
		if s, ok := stringLitValue(e); ok && s == want {
			return true
		}
	}
	return false
}

func isEqualityWithLiteral(cond ast.Expr, op token.Token, want string) bool {
	cond = unwrapParens(cond)
	if bin, ok := cond.(*ast.BinaryExpr); ok {
		if bin.Op == token.LAND && op == token.EQL {
			return isEqualityWithLiteral(bin.X, op, want) || isEqualityWithLiteral(bin.Y, op, want)
		}
		if bin.Op == op {
			if s, ok := stringLitValue(bin.Y); ok && s == want {
				return true
			}
			if s, ok := stringLitValue(bin.X); ok && s == want {
				return true
			}
		}
	}
	if op == token.EQL {
		if call, ok := cond.(*ast.CallExpr); ok && len(call.Args) == 2 && exprName(call.Fun) == "strings.EqualFold" {
			if s, ok := stringLitValue(call.Args[0]); ok && s == want {
				return true
			}
			if s, ok := stringLitValue(call.Args[1]); ok && s == want {
				return true
			}
		}
	}
	return false
}

func blockAlwaysReturns(blk *ast.BlockStmt) bool {
	if blk == nil || len(blk.List) == 0 {
		return false
	}
	last := blk.List[len(blk.List)-1]
	_, isRet := last.(*ast.ReturnStmt)
	return isRet
}

// collectGuardStmtControls harvests unconditional sequential calls and genuine guard-clause
// checks (`if !auth() { return }`, `if err := auth(); err != nil { return }`), while rejecting
// loops, defers, inverted early returns (`if auth() { return }`), and short-circuited compounds.
func (gb *graphBuilder) collectGuardStmtControls(pf *parsedFile, stmt ast.Stmt) []string {
	if stmt == nil {
		return nil
	}
	switch s := stmt.(type) {
	case *ast.IfStmt:
		if !blockAlwaysReturns(s.Body) || s.Else != nil {
			return nil
		}
		if exprHasDisallowedGuardCompound(s.Cond) {
			return nil
		}
		if s.Init != nil && isErrorOrNotOKCond(s.Cond) {
			return gb.collectGuardStmtControls(pf, s.Init)
		}
		return gb.collectCondGuardCallControls(pf, s.Cond)
	case *ast.ExprStmt:
		if c, ok := unwrapParens(s.X).(*ast.CallExpr); ok {
			return gb.callControls(pf, c)
		}
		return nil
	case *ast.AssignStmt:
		var out []string
		for _, rhs := range s.Rhs {
			if c, ok := unwrapParens(rhs).(*ast.CallExpr); ok {
				out = append(out, gb.callControls(pf, c)...)
			}
		}
		return out
	case *ast.DeclStmt:
		var out []string
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						if c, ok := unwrapParens(val).(*ast.CallExpr); ok {
							out = append(out, gb.callControls(pf, c)...)
						}
					}
				}
			}
		}
		return out
	default:
		return nil
	}
}

func exprHasDisallowedGuardCompound(cond ast.Expr) bool {
	var bad bool
	ast.Inspect(cond, func(n ast.Node) bool {
		if bin, ok := n.(*ast.BinaryExpr); ok {
			if bin.Op == token.LOR {
				bad = true
				return false
			}
			if bin.Op == token.LAND {
				// Reject `method == "ping" && !authorize()` style short-circuit guards.
				if exprContainsLiteralComparison(bin.X) || exprContainsLiteralComparison(bin.Y) {
					bad = true
					return false
				}
			}
		}
		return true
	})
	return bad
}

func exprContainsLiteralComparison(e ast.Expr) bool {
	var has bool
	ast.Inspect(e, func(n ast.Node) bool {
		if bin, ok := n.(*ast.BinaryExpr); ok && (bin.Op == token.EQL || bin.Op == token.NEQ) {
			if _, ok := unwrapParens(bin.X).(*ast.BasicLit); ok {
				has = true
				return false
			}
			if _, ok := unwrapParens(bin.Y).(*ast.BasicLit); ok {
				has = true
				return false
			}
		}
		return true
	})
	return has
}

func isErrorOrNotOKCond(cond ast.Expr) bool {
	cond = unwrapParens(cond)
	if u, ok := cond.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		_, isIdent := unwrapParens(u.X).(*ast.Ident)
		return isIdent
	}
	if bin, ok := cond.(*ast.BinaryExpr); ok && bin.Op == token.NEQ {
		if id, ok := unwrapParens(bin.Y).(*ast.Ident); ok && id.Name == "nil" {
			return true
		}
		if id, ok := unwrapParens(bin.X).(*ast.Ident); ok && id.Name == "nil" {
			return true
		}
	}
	return false
}

func (gb *graphBuilder) collectCondGuardCallControls(pf *parsedFile, cond ast.Expr) []string {
	cond = unwrapParens(cond)
	switch x := cond.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			if c, ok := unwrapParens(x.X).(*ast.CallExpr); ok {
				return gb.callControls(pf, c)
			}
		}
	case *ast.BinaryExpr:
		if x.Op == token.EQL {
			if c, ok := unwrapParens(x.X).(*ast.CallExpr); ok && isBoolIdent(x.Y, "false") {
				return gb.callControls(pf, c)
			}
			if c, ok := unwrapParens(x.Y).(*ast.CallExpr); ok && isBoolIdent(x.X, "false") {
				return gb.callControls(pf, c)
			}
		}
	case *ast.CallExpr:
		// Only positive predicates whose semantics mean "block when true" (e.g., shouldBlock()).
		name := strings.ToLower(exprName(x.Fun))
		if strings.Contains(name, "shouldblock") || strings.Contains(name, "isblocked") || strings.Contains(name, "deny") {
			return gb.callControls(pf, x)
		}
	}
	return nil
}

func isBoolIdent(expr ast.Expr, want string) bool {
	id, ok := unwrapParens(expr).(*ast.Ident)
	return ok && id.Name == want
}

func (gb *graphBuilder) callControls(pf *parsedFile, call *ast.CallExpr) []string {
	pkgPath, recvType, sel := gb.resolveCallSignature(pf, call)
	sym := sel
	if pkgPath != "" {
		sym = pkgPath + "." + sel
	}
	if recvType != "" {
		sym = recvType + "." + sel
	}
	return filterDomainControls(classifyControl(sym, gb.cfg))
}

func dedupControls(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	slices.Sort(out)
	return slices.Compact(out)
}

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
// dispatchers across bounded call/nesting depth <= maxSwitchDepth (4) with cycle guards.
func (gb *graphBuilder) extractCLISwitchCommands() {
	visitedSwitches := make(map[*ast.SwitchStmt]bool)
	emitted := make(map[string]bool)

	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			if !funcContainsCLIArgsOrigin(pf, fd.Body) {
				continue
			}
			ownerKey := makeFuncKey(pf.pkgPath, receiverTypeName(fd.Recv), fd.Name.Name)
			visitedFuncs := map[string]bool{ownerKey: true}
			gb.walkCLIStmtList(pf, ownerKey, fd.Body.List, "", map[string]bool{}, map[string]bool{}, 0, false, visitedFuncs, visitedSwitches, emitted)
		}
	}
}

func funcContainsCLIArgsOrigin(pf *parsedFile, body *ast.BlockStmt) bool {
	var found bool
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if isOSArgsSelector(pf, x) {
				found = true
				return false
			}
		case *ast.CallExpr:
			if isFlagArgsCall(pf, x) || isFlagArgCall(pf, x) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func (gb *graphBuilder) walkCLIStmtList(
	pf *parsedFile,
	ownerKey string,
	stmts []ast.Stmt,
	prefix string,
	sliceVars map[string]bool,
	elemVars map[string]bool,
	depth int,
	inCase bool,
	visitedFuncs map[string]bool,
	visitedSwitches map[*ast.SwitchStmt]bool,
	emitted map[string]bool,
) int {
	return gb.walkCLIStmtListMut(pf, ownerKey, stmts, prefix, cloneBoolMap(sliceVars), cloneBoolMap(elemVars), depth, inCase, visitedFuncs, visitedSwitches, emitted)
}

func (gb *graphBuilder) walkCLIStmtListMut(
	pf *parsedFile,
	ownerKey string,
	stmts []ast.Stmt,
	prefix string,
	localSlices map[string]bool,
	localElems map[string]bool,
	depth int,
	inCase bool,
	visitedFuncs map[string]bool,
	visitedSwitches map[*ast.SwitchStmt]bool,
	emitted map[string]bool,
) int {
	extracted := 0

	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for i, name := range vs.Names {
							if name != nil && name.Name != "_" && i < len(vs.Values) {
								propagateCLIArgAssign(pf, name.Name, vs.Values[i], localSlices, localElems)
							}
						}
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				if i >= len(s.Rhs) {
					continue
				}
				if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
					propagateCLIArgAssign(pf, id.Name, s.Rhs[i], localSlices, localElems)
				}
			}
			for _, rhs := range s.Rhs {
				extracted += gb.followCLICallsInNode(pf, rhs, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			}
		case *ast.BlockStmt:
			extracted += gb.walkCLIStmtListMut(pf, ownerKey, s.List, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
		case *ast.IfStmt:
			if s.Init != nil {
				extracted += gb.walkCLIStmtListMut(pf, ownerKey, []ast.Stmt{s.Init}, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			}
			if s.Body != nil {
				extracted += gb.walkCLIStmtListMut(pf, ownerKey, s.Body.List, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			}
			if elseBlk, ok := s.Else.(*ast.BlockStmt); ok {
				extracted += gb.walkCLIStmtListMut(pf, ownerKey, elseBlk.List, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			} else if elseIf, ok := s.Else.(*ast.IfStmt); ok {
				extracted += gb.walkCLIStmtListMut(pf, ownerKey, []ast.Stmt{elseIf}, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			}
		case *ast.ForStmt:
			if s.Body != nil {
				extracted += gb.walkCLIStmtListMut(pf, ownerKey, s.Body.List, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				extracted += gb.walkCLIStmtListMut(pf, ownerKey, s.Body.List, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
			}
		case *ast.SwitchStmt:
			if s.Init != nil {
				if assign, ok := s.Init.(*ast.AssignStmt); ok {
					for i, lhs := range assign.Lhs {
						if i < len(assign.Rhs) {
							if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
								propagateCLIArgAssign(pf, id.Name, assign.Rhs[i], localSlices, localElems)
							}
						}
					}
				}
			}
			swDepth := depth
			if depth == 0 || inCase {
				swDepth = depth + 1
			}
			if swDepth <= maxSwitchDepth && !visitedSwitches[s] && isCLIArgElemExpr(pf, s.Tag, localSlices, localElems) {
				visitedSwitches[s] = true
				n := gb.extractCLISwitchStmt(pf, ownerKey, s, prefix, localSlices, localElems, swDepth, visitedFuncs, visitedSwitches, emitted)
				delete(visitedSwitches, s)
				extracted += n
				continue
			}
			if s.Body != nil {
				for _, bs := range s.Body.List {
					if cc, ok := bs.(*ast.CaseClause); ok {
						extracted += gb.walkCLIStmtList(pf, ownerKey, cc.Body, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
					}
				}
			}
		case *ast.ExprStmt, *ast.ReturnStmt, *ast.DeferStmt, *ast.GoStmt:
			extracted += gb.followCLICallsInNode(pf, stmt, prefix, localSlices, localElems, depth, inCase, visitedFuncs, visitedSwitches, emitted)
		}
	}
	return extracted
}

func (gb *graphBuilder) extractCLISwitchStmt(
	pf *parsedFile,
	ownerKey string,
	sw *ast.SwitchStmt,
	prefix string,
	sliceVars map[string]bool,
	elemVars map[string]bool,
	swDepth int,
	visitedFuncs map[string]bool,
	visitedSwitches map[*ast.SwitchStmt]bool,
	emitted map[string]bool,
) int {
	if sw.Body == nil {
		return 0
	}
	extracted := 0
	for _, bs := range sw.Body.List {
		cc, ok := bs.(*ast.CaseClause)
		if !ok || len(cc.List) == 0 {
			continue
		}
		var cmdNames []string
		for _, expr := range cc.List {
			s, ok := stringLitValue(expr)
			if !ok {
				continue
			}
			s = strings.TrimSpace(s)
			if s == "" || strings.HasPrefix(s, "-") {
				continue
			}
			cmdNames = append(cmdNames, s)
		}
		if len(cmdNames) == 0 {
			continue
		}

		line := pf.fset.Position(cc.Pos()).Line
		for _, sub := range cmdNames {
			fullCmd := sub
			if prefix != "" {
				fullCmd = prefix + " " + sub
			}
			childExtracted := 0
			if swDepth < maxSwitchDepth {
				childExtracted = gb.walkCLIStmtList(pf, ownerKey, cc.Body, fullCmd, sliceVars, elemVars, swDepth, true, visitedFuncs, visitedSwitches, emitted)
			}
			if childExtracted > 0 {
				extracted += childExtracted
				continue
			}
			emitKey := fmt.Sprintf("%s|%s|%d", fullCmd, pf.relPath, line)
			if emitted[emitKey] {
				continue
			}
			emitted[emitKey] = true
			extracted++

			entryID := fmt.Sprintf("surface:cli:%s:%s:%d", fullCmd, pf.relPath, line)
			gb.addNode(graph.Node{
				ID:            entryID,
				Layer:         graph.LayerSurface,
				Kind:          "cli_cmd",
				TrustBoundary: graph.TrustBoundaryLocalCLI,
				Name:          fullCmd,
				File:          pf.relPath,
				StartLine:     line,
				EndLine:       line,
			})
			gb.linkCaseBodyTarget(entryID, pf, cc.Body, line, nil)
		}
	}
	return extracted
}

func (gb *graphBuilder) followCLICallsInNode(
	pf *parsedFile,
	node ast.Node,
	prefix string,
	sliceVars map[string]bool,
	elemVars map[string]bool,
	depth int,
	inCase bool,
	visitedFuncs map[string]bool,
	visitedSwitches map[*ast.SwitchStmt]bool,
	emitted map[string]bool,
) int {
	nextDepth := depth + 1
	if nextDepth > maxSwitchDepth {
		return 0
	}
	var calls []*ast.CallExpr
	ast.Inspect(node, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			calls = append(calls, c)
		}
		return true
	})

	extracted := 0
	for _, call := range calls {
		callee := gb.resolveCallToFuncDef(pf, call)
		if callee == nil || callee.decl.Body == nil || callee.decl.Type == nil {
			continue
		}
		if visitedFuncs[callee.key] {
			continue
		}
		slots := flattenParamSlots(callee.decl.Type.Params)
		calleeSlices := make(map[string]bool)
		calleeElems := make(map[string]bool)
		for i, arg := range call.Args {
			if i >= len(slots) || slots[i].ident == nil {
				continue
			}
			pName := slots[i].ident.Name
			if pName == "_" {
				continue
			}
			if isCLIArgSliceExpr(pf, arg, sliceVars) {
				calleeSlices[pName] = true
			}
			if isCLIArgElemExpr(pf, arg, sliceVars, elemVars) {
				calleeElems[pName] = true
			}
		}
		if len(calleeSlices) == 0 && len(calleeElems) == 0 {
			continue
		}
		visitedFuncs[callee.key] = true
		extracted += gb.walkCLIStmtList(callee.pf, callee.key, callee.decl.Body.List, prefix, calleeSlices, calleeElems, nextDepth, false, visitedFuncs, visitedSwitches, emitted)
		delete(visitedFuncs, callee.key)
	}
	return extracted
}

func propagateCLIArgAssign(pf *parsedFile, lhsName string, rhs ast.Expr, sliceVars, elemVars map[string]bool) {
	if lhsName == "" || lhsName == "_" || rhs == nil {
		return
	}
	if isCLIArgSliceExpr(pf, rhs, sliceVars) {
		sliceVars[lhsName] = true
	}
	if isCLIArgElemExpr(pf, rhs, sliceVars, elemVars) {
		elemVars[lhsName] = true
	}
}

func isCLIArgSliceExpr(pf *parsedFile, expr ast.Expr, sliceVars map[string]bool) bool {
	expr = unwrapParens(expr)
	if expr == nil {
		return false
	}
	switch x := expr.(type) {
	case *ast.SelectorExpr:
		return isOSArgsSelector(pf, x)
	case *ast.SliceExpr:
		return isCLIArgSliceExpr(pf, x.X, sliceVars)
	case *ast.Ident:
		return sliceVars[x.Name]
	case *ast.CallExpr:
		return isFlagArgsCall(pf, x)
	}
	return false
}

func isCLIArgElemExpr(pf *parsedFile, expr ast.Expr, sliceVars, elemVars map[string]bool) bool {
	expr = unwrapParens(expr)
	if expr == nil {
		return false
	}
	switch x := expr.(type) {
	case *ast.IndexExpr:
		return isCLIArgSliceExpr(pf, x.X, sliceVars)
	case *ast.Ident:
		return elemVars[x.Name]
	case *ast.CallExpr:
		if isFlagArgCall(pf, x) {
			return true
		}
		if len(x.Args) == 1 && isCLIArgNormalizerCall(pf, x) {
			return isCLIArgElemExpr(pf, x.Args[0], sliceVars, elemVars)
		}
	}
	return false
}

func isOSArgsSelector(pf *parsedFile, sel *ast.SelectorExpr) bool {
	if sel == nil || sel.Sel == nil || sel.Sel.Name != "Args" {
		return false
	}
	if pf.types != nil {
		if obj := pf.types.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil {
			return obj.Pkg().Path() == "os"
		}
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		if imp, exists := pf.imports[id.Name]; exists {
			return imp == "os"
		}
		return id.Name == "os"
	}
	return false
}

func isFlagArgsCall(pf *parsedFile, call *ast.CallExpr) bool {
	pkgPath, recvType, sel := gbCallSigNoBuilder(pf, call)
	return sel == "Args" && (pkgPath == "flag" || strings.HasSuffix(recvType, "FlagSet"))
}

func isFlagArgCall(pf *parsedFile, call *ast.CallExpr) bool {
	pkgPath, recvType, sel := gbCallSigNoBuilder(pf, call)
	return sel == "Arg" && (pkgPath == "flag" || strings.HasSuffix(recvType, "FlagSet"))
}

func isCLIArgNormalizerCall(pf *parsedFile, call *ast.CallExpr) bool {
	pkgPath, _, sel := gbCallSigNoBuilder(pf, call)
	switch sel {
	case "TrimSpace", "ToLower", "ToUpper":
		return pkgPath == "strings" || exprName(call.Fun) == "strings."+sel
	case "Base":
		return pkgPath == "path/filepath" || pkgPath == "path" || exprName(call.Fun) == "filepath.Base"
	}
	return false
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
