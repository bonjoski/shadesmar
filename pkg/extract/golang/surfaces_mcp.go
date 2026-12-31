package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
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
