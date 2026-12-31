package golang

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"
)

const (
	maxWrapperDepth     = 8
	maxWrapperExprSteps = 64
	maxExpandSteps      = 256
)

type pendingHTTPRoute struct {
	entryID    string
	pf         *parsedFile
	ownerKey   string
	recvVarID  string
	targetExpr ast.Expr
	localMW    []middlewareRef
}

type outerHandlerSite struct {
	pf                 *parsedFile
	ownerKey           string
	pos                token.Pos
	expr               ast.Expr
	defaultServeMuxNil bool
}

type pendingEmptyServer struct {
	pf          *parsedFile
	ownerKey    string
	pos         token.Pos
	srvTargetID string
}

type assignmentSite struct {
	pf          *parsedFile
	ownerKey    string
	pos         token.Pos
	rhs         ast.Expr
	recvID      string
	conditional bool
}

type returnSite struct {
	pf   *parsedFile
	pos  token.Pos
	expr ast.Expr
}

type muxChildLink struct {
	childID string
	mws     []middlewareRef
}

type outerBinding struct {
	targetMuxID string
	mws         []middlewareRef
}

type boundParamExpr struct {
	pf       *parsedFile
	ownerKey string
	pos      token.Pos
	expr     ast.Expr
}

type outerTraceState struct {
	visitedExprs   map[ast.Expr]bool
	visitedAssigns map[string]bool
	visitedFuncs   map[string]bool
	visitedParams  map[string]bool
	paramBindings  map[string]boundParamExpr
	steps          int
}

func (gb *graphBuilder) indexProgramBindings() {
	// Pre-index package-level variable names for syntax-only (pf.types == nil) fallback.
	gb.preindexPkgLevelVars()

	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					gb.indexVarGenDecl(pf, "", d, false)
				}
			case *ast.FuncDecl:
				if d.Body == nil || d.Name == nil {
					continue
				}
				ownerKey := makeFuncKey(pf.pkgPath, receiverTypeName(d.Recv), d.Name.Name)
				gb.indexStmtsBindings(pf, ownerKey, d.Body.List, false)
			}
		}
	}

	gb.flushPendingEmptyServers()
	gb.sortAssignmentsByLocation()
}

func (gb *graphBuilder) preindexPkgLevelVars() {
	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			if gb.pkgLevelVars[pf.pkgPath] == nil {
				gb.pkgLevelVars[pf.pkgPath] = make(map[string]bool)
			}
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range vs.Names {
						if name != nil && name.Name != "_" {
							gb.pkgLevelVars[pf.pkgPath][name.Name] = true
						}
					}
				}
			}
		}
	}
}

func (gb *graphBuilder) indexVarGenDecl(pf *parsedFile, ownerKey string, gd *ast.GenDecl, conditional bool) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			if name == nil || name.Name == "_" {
				continue
			}
			targetID := gb.exprTargetVarID(pf, ownerKey, name)
			if i >= len(vs.Values) {
				if targetID != "" && gb.isHTTPServerTypeExpr(pf, vs.Type) {
					gb.recordPendingEmptyServer(pf, ownerKey, vs.Pos(), targetID)
				}
				continue
			}
			if targetID != "" {
				gb.recordAssignment(targetID, assignmentSite{
					pf:          pf,
					ownerKey:    ownerKey,
					pos:         vs.Pos(),
					rhs:         vs.Values[i],
					conditional: conditional,
				})
				if gb.isNewHTTPServerCall(pf, vs.Values[i]) {
					gb.recordPendingEmptyServer(pf, ownerKey, vs.Pos(), targetID)
				}
			}
			gb.scanExprForOuterServer(pf, ownerKey, vs.Values[i], targetID, conditional)
			if ownerKey != "" {
				gb.indexExprBindings(pf, ownerKey, vs.Values[i])
			}
		}
	}
}

func (gb *graphBuilder) recordPendingEmptyServer(pf *parsedFile, ownerKey string, pos token.Pos, srvTargetID string) {
	gb.httpServerVars[srvTargetID] = true
	gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
		pf:          pf,
		ownerKey:    ownerKey,
		pos:         pos,
		srvTargetID: srvTargetID,
	})
}

func (gb *graphBuilder) flushPendingEmptyServers() {
	// Any &http.Server{} (or zero-value http.Server) without an unconditional Handler serves http.DefaultServeMux unguarded.
	seenEmptySrv := make(map[string]bool)
	for _, empty := range gb.pendingEmptyServers {
		if empty.srvTargetID != "" {
			if gb.serverHandlerAssigned[empty.srvTargetID] || gb.serverHasHandlerLit[empty.srvTargetID] {
				continue
			}
			if seenEmptySrv[empty.srvTargetID] {
				continue
			}
			seenEmptySrv[empty.srvTargetID] = true
		}
		gb.outerHandlers = append(gb.outerHandlers, outerHandlerSite{
			pf:                 empty.pf,
			ownerKey:           empty.ownerKey,
			pos:                empty.pos,
			defaultServeMuxNil: true,
		})
	}
}

func (gb *graphBuilder) sortAssignmentsByLocation() {
	for targetID := range gb.assignmentsByTarget {
		list := gb.assignmentsByTarget[targetID]
		slices.SortFunc(list, func(a, b assignmentSite) int {
			if a.pf.relPath != b.pf.relPath {
				return strings.Compare(a.pf.relPath, b.pf.relPath)
			}
			if a.pos < b.pos {
				return -1
			}
			if a.pos > b.pos {
				return 1
			}
			return 0
		})
		gb.assignmentsByTarget[targetID] = list
	}
}

func (gb *graphBuilder) indexStmtsBindings(pf *parsedFile, ownerKey string, stmts []ast.Stmt, conditional bool) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.BlockStmt:
			gb.indexStmtsBindings(pf, ownerKey, s.List, conditional)
		case *ast.IfStmt:
			gb.indexIfStmtBindings(pf, ownerKey, s, conditional)
		case *ast.SwitchStmt:
			if s.Init != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Init}, conditional)
			}
			gb.indexExprBindings(pf, ownerKey, s.Tag)
			gb.indexCaseBodyBindings(pf, ownerKey, s.Body)
		case *ast.TypeSwitchStmt:
			if s.Init != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Init}, conditional)
			}
			if s.Assign != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Assign}, conditional)
			}
			gb.indexCaseBodyBindings(pf, ownerKey, s.Body)
		case *ast.SelectStmt:
			if s.Body != nil {
				for _, bs := range s.Body.List {
					if cc, ok := bs.(*ast.CommClause); ok {
						gb.indexStmtsBindings(pf, ownerKey, cc.Body, true)
					}
				}
			}
		case *ast.ForStmt:
			if s.Init != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Init}, true)
			}
			if s.Body != nil {
				gb.indexStmtsBindings(pf, ownerKey, s.Body.List, true)
			}
		case *ast.RangeStmt:
			gb.indexExprBindings(pf, ownerKey, s.X)
			if s.Body != nil {
				gb.indexStmtsBindings(pf, ownerKey, s.Body.List, true)
			}
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok {
				gb.indexVarGenDecl(pf, ownerKey, gd, conditional)
			}
		case *ast.AssignStmt:
			gb.indexAssignStmtBindings(pf, ownerKey, s, conditional)
		case *ast.ReturnStmt:
			for _, res := range s.Results {
				gb.scanExprForOuterServer(pf, ownerKey, res, "", conditional)
				gb.indexExprBindings(pf, ownerKey, res)
				if isLiteralNil(res) {
					continue
				}
				gb.returnsByFunc[ownerKey] = append(gb.returnsByFunc[ownerKey], returnSite{
					pf:   pf,
					pos:  s.Pos(),
					expr: res,
				})
			}
		case *ast.ExprStmt:
			gb.scanExprForOuterServer(pf, ownerKey, s.X, "", conditional)
			gb.indexExprBindings(pf, ownerKey, s.X)
		case *ast.GoStmt:
			if s.Call != nil {
				gb.scanExprForOuterServer(pf, ownerKey, s.Call, "", conditional)
				gb.indexExprBindings(pf, ownerKey, s.Call)
			}
		case *ast.DeferStmt:
			if s.Call != nil {
				gb.scanExprForOuterServer(pf, ownerKey, s.Call, "", conditional)
				gb.indexExprBindings(pf, ownerKey, s.Call)
			}
		}
	}
}

func (gb *graphBuilder) indexIfStmtBindings(pf *parsedFile, ownerKey string, s *ast.IfStmt, conditional bool) {
	if s.Init != nil {
		gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Init}, conditional)
	}
	gb.scanExprForOuterServer(pf, ownerKey, s.Cond, "", true)
	gb.indexExprBindings(pf, ownerKey, s.Cond)
	if s.Body != nil {
		gb.indexStmtsBindings(pf, ownerKey, s.Body.List, true)
	}
	if elseBlk, ok := s.Else.(*ast.BlockStmt); ok {
		gb.indexStmtsBindings(pf, ownerKey, elseBlk.List, true)
	} else if elseIf, ok := s.Else.(*ast.IfStmt); ok {
		gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{elseIf}, true)
	}
}

func (gb *graphBuilder) indexCaseBodyBindings(pf *parsedFile, ownerKey string, body *ast.BlockStmt) {
	if body == nil {
		return
	}
	for _, bs := range body.List {
		if cc, ok := bs.(*ast.CaseClause); ok {
			gb.indexStmtsBindings(pf, ownerKey, cc.Body, true)
		}
	}
}

func (gb *graphBuilder) indexAssignStmtBindings(pf *parsedFile, ownerKey string, s *ast.AssignStmt, conditional bool) {
	for i, lhs := range s.Lhs {
		if i >= len(s.Rhs) {
			continue
		}
		rhs := s.Rhs[i]
		var recvID string
		if sel, ok := lhs.(*ast.SelectorExpr); ok {
			recvID = gb.exprTargetVarID(pf, ownerKey, sel.X)
			if sel.Sel != nil && sel.Sel.Name == "Handler" && gb.isHTTPServerReceiver(pf, ownerKey, sel.X) {
				if !conditional {
					if srvID := gb.exprTargetVarID(pf, ownerKey, sel.X); srvID != "" {
						gb.serverHandlerAssigned[srvID] = true
					}
				}
				gb.outerHandlers = append(gb.outerHandlers, outerHandlerSite{
					pf:                 pf,
					ownerKey:           ownerKey,
					pos:                s.Pos(),
					expr:               rhs,
					defaultServeMuxNil: isLiteralNil(rhs),
				})
			}
		}
		targetID := gb.exprTargetVarID(pf, ownerKey, lhs)
		if targetID != "" {
			gb.recordAssignment(targetID, assignmentSite{
				pf:          pf,
				ownerKey:    ownerKey,
				pos:         s.Pos(),
				rhs:         rhs,
				recvID:      recvID,
				conditional: conditional,
			})
			if gb.isNewHTTPServerCall(pf, rhs) {
				gb.recordPendingEmptyServer(pf, ownerKey, s.Pos(), targetID)
			}
		}
		gb.scanExprForOuterServer(pf, ownerKey, rhs, targetID, conditional)
		gb.indexExprBindings(pf, ownerKey, rhs)
	}
}

func (gb *graphBuilder) indexExprBindings(pf *parsedFile, ownerKey string, expr ast.Expr) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			gb.scanServerLit(pf, ownerKey, x, "", false)
		case *ast.FuncLit:
			if x.Body != nil {
				gb.indexStmtsBindings(pf, ownerKey, x.Body.List, true)
			}
			return false
		case *ast.CallExpr:
			pkgPath, recvType, sel := gb.resolveCallSignature(pf, x)
			if isNetHTTPServeCall(pf, x, pkgPath, recvType, sel) {
				if hArg := serveCallHandlerArg(sel, x.Args); hArg != nil {
					gb.outerHandlers = append(gb.outerHandlers, outerHandlerSite{
						pf:                 pf,
						ownerKey:           ownerKey,
						pos:                x.Pos(),
						expr:               hArg,
						defaultServeMuxNil: isLiteralNil(hArg),
					})
				}
			} else if isServerMethodServeCall(sel) {
				if selExpr, ok := x.Fun.(*ast.SelectorExpr); ok && gb.isHTTPServerReceiver(pf, ownerKey, selExpr.X) {
					if srvID := gb.exprTargetVarID(pf, ownerKey, selExpr.X); srvID != "" && !gb.serverHandlerAssigned[srvID] && !gb.serverHasHandlerLit[srvID] && isZeroValueOrLocalHTTPServer(pf, selExpr.X) {
						gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
							pf:          pf,
							ownerKey:    ownerKey,
							pos:         x.Pos(),
							srvTargetID: srvID,
						})
					}
				}
			}
			// Record inter-procedural router argument aliases such as registerRoutes(mux).
			if callee := gb.resolveCallToFuncDef(pf, x); callee != nil && callee.decl.Type != nil {
				slots := flattenParamSlots(callee.decl.Type.Params)
				for i, arg := range x.Args {
					if i >= len(slots) || slots[i].ident == nil {
						continue
					}
					callerTarget := gb.exprTargetVarID(pf, ownerKey, arg)
					calleeParamTarget := gb.exprTargetVarID(callee.pf, callee.key, slots[i].ident)
					if callerTarget != "" && calleeParamTarget != "" && callerTarget != calleeParamTarget {
						gb.passedRouterArgs[callerTarget] = append(gb.passedRouterArgs[callerTarget], calleeParamTarget)
						gb.paramPassedFrom[calleeParamTarget] = append(gb.paramPassedFrom[calleeParamTarget], boundParamExpr{
							pf:       pf,
							ownerKey: ownerKey,
							pos:      x.Pos(),
							expr:     arg,
						})
					}
				}
			}
		}
		return true
	})
}

func (gb *graphBuilder) recordAssignment(targetID string, site assignmentSite) {
	if targetID == "" || site.rhs == nil {
		return
	}
	gb.assignmentsByTarget[targetID] = append(gb.assignmentsByTarget[targetID], site)
}

func (gb *graphBuilder) scanExprForOuterServer(pf *parsedFile, ownerKey string, expr ast.Expr, assignedTargetID string, conditional bool) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if _, isFn := n.(*ast.FuncLit); isFn {
			return false
		}
		if lit, ok := n.(*ast.CompositeLit); ok {
			if gb.scanServerLit(pf, ownerKey, lit, assignedTargetID, conditional) {
				return false
			}
		}
		return true
	})
}
