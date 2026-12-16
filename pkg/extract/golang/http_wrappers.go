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

	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if name == nil || name.Name == "_" {
							continue
						}
						targetID := gb.exprTargetVarID(pf, "", name)
						if i >= len(vs.Values) {
							if targetID != "" && gb.isHTTPServerTypeExpr(pf, vs.Type) {
								gb.httpServerVars[targetID] = true
								gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
									pf:          pf,
									ownerKey:    "",
									pos:         vs.Pos(),
									srvTargetID: targetID,
								})
							}
							continue
						}
						if targetID != "" {
							gb.recordAssignment(targetID, assignmentSite{
								pf:  pf,
								pos: vs.Pos(),
								rhs: vs.Values[i],
							})
							if gb.isNewHTTPServerCall(pf, vs.Values[i]) {
								gb.httpServerVars[targetID] = true
								gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
									pf:          pf,
									ownerKey:    "",
									pos:         vs.Pos(),
									srvTargetID: targetID,
								})
							}
						}
						gb.scanExprForOuterServer(pf, "", vs.Values[i], targetID, false)
					}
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
		case *ast.SwitchStmt:
			if s.Init != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Init}, conditional)
			}
			gb.indexExprBindings(pf, ownerKey, s.Tag)
			if s.Body != nil {
				for _, bs := range s.Body.List {
					if cc, ok := bs.(*ast.CaseClause); ok {
						gb.indexStmtsBindings(pf, ownerKey, cc.Body, true)
					}
				}
			}
		case *ast.TypeSwitchStmt:
			if s.Init != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Init}, conditional)
			}
			if s.Assign != nil {
				gb.indexStmtsBindings(pf, ownerKey, []ast.Stmt{s.Assign}, conditional)
			}
			if s.Body != nil {
				for _, bs := range s.Body.List {
					if cc, ok := bs.(*ast.CaseClause); ok {
						gb.indexStmtsBindings(pf, ownerKey, cc.Body, true)
					}
				}
			}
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
								gb.httpServerVars[targetID] = true
								gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
									pf:          pf,
									ownerKey:    ownerKey,
									pos:         vs.Pos(),
									srvTargetID: targetID,
								})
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
								gb.httpServerVars[targetID] = true
								gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
									pf:          pf,
									ownerKey:    ownerKey,
									pos:         vs.Pos(),
									srvTargetID: targetID,
								})
							}
						}
						gb.scanExprForOuterServer(pf, ownerKey, vs.Values[i], targetID, conditional)
						gb.indexExprBindings(pf, ownerKey, vs.Values[i])
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				if i < len(s.Rhs) {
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
							gb.httpServerVars[targetID] = true
							gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
								pf:          pf,
								ownerKey:    ownerKey,
								pos:         s.Pos(),
								srvTargetID: targetID,
							})
						}
					}
					gb.scanExprForOuterServer(pf, ownerKey, rhs, targetID, conditional)
					gb.indexExprBindings(pf, ownerKey, rhs)
				}
			}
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

func (gb *graphBuilder) scanServerLit(pf *parsedFile, ownerKey string, lit *ast.CompositeLit, assignedTargetID string, conditional bool) bool {
	if lit == nil || !gb.isHTTPServerComposite(pf, lit) {
		return false
	}
	if assignedTargetID != "" {
		gb.httpServerVars[assignedTargetID] = true
	}
	if gb.seenServerLits[lit] {
		return true
	}
	gb.seenServerLits[lit] = true

	var handlerExpr ast.Expr
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "Handler" {
			continue
		}
		handlerExpr = kv.Value
		break
	}
	if handlerExpr == nil {
		gb.pendingEmptyServers = append(gb.pendingEmptyServers, pendingEmptyServer{
			pf:          pf,
			ownerKey:    ownerKey,
			pos:         lit.Pos(),
			srvTargetID: assignedTargetID,
		})
		return true
	}
	if !conditional && assignedTargetID != "" {
		gb.serverHasHandlerLit[assignedTargetID] = true
	}
	gb.outerHandlers = append(gb.outerHandlers, outerHandlerSite{
		pf:                 pf,
		ownerKey:           ownerKey,
		pos:                lit.Pos(),
		expr:               handlerExpr,
		defaultServeMuxNil: isLiteralNil(handlerExpr),
	})
	return true
}

func isServerMethodServeCall(sel string) bool {
	switch sel {
	case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
		return true
	default:
		return false
	}
}

func isZeroValueOrLocalHTTPServer(pf *parsedFile, expr ast.Expr) bool {
	id, ok := unwrapParens(expr).(*ast.Ident)
	if !ok {
		return false
	}
	if pf.types != nil {
		if obj := lookupIdentObj(pf.types, id); obj != nil {
			if v, ok := obj.(*types.Var); ok && !v.IsField() {
				return true
			}
		}
	}
	return false
}

func (gb *graphBuilder) isHTTPServerTypeExpr(pf *parsedFile, typeExpr ast.Expr) bool {
	if typeExpr == nil {
		return false
	}
	if pf.types != nil {
		if tv, ok := pf.types.Types[typeExpr]; ok && isValidGoType(tv.Type) {
			return isHTTPServerType(tv.Type)
		}
	}
	sel, ok := typeExpr.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Server" {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		if imp, exists := pf.imports[id.Name]; exists {
			return imp == "net/http"
		}
		return id.Name == "http"
	}
	return false
}

func (gb *graphBuilder) isNewHTTPServerCall(pf *parsedFile, expr ast.Expr) bool {
	call, ok := unwrapParens(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "new" {
		return false
	}
	return gb.isHTTPServerTypeExpr(pf, call.Args[0])
}

func isNetHTTPServeCall(pf *parsedFile, call *ast.CallExpr, pkgPath, recvType, sel string) bool {
	switch sel {
	case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
	default:
		return false
	}
	if recvType == "" && pkgPath == "net/http" {
		return true
	}
	if selExpr, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := selExpr.X.(*ast.Ident); ok {
			if impPath, exists := pf.imports[id.Name]; exists && impPath == "net/http" {
				return true
			}
			if id.Name == "http" && pkgPath == "" {
				return true
			}
		}
	}
	return false
}

func serveCallHandlerArg(sel string, args []ast.Expr) ast.Expr {
	switch sel {
	case "ListenAndServe", "Serve", "ServeTLS":
		if len(args) >= 2 {
			return args[1]
		}
	case "ListenAndServeTLS":
		if len(args) >= 4 {
			return args[3]
		}
	}
	return nil
}

func (gb *graphBuilder) isHTTPServerComposite(pf *parsedFile, lit *ast.CompositeLit) bool {
	if lit == nil {
		return false
	}
	if pf.types != nil {
		if tv, ok := pf.types.Types[lit]; ok && isValidGoType(tv.Type) {
			if isHTTPServerType(tv.Type) {
				return true
			}
		}
	}
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Server" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if impPath, exists := pf.imports[id.Name]; exists {
		return impPath == "net/http"
	}
	return id.Name == "http"
}

func (gb *graphBuilder) isHTTPServerReceiver(pf *parsedFile, ownerKey string, recv ast.Expr) bool {
	if recv == nil {
		return false
	}
	if pf.types != nil {
		if tv, ok := pf.types.Types[recv]; ok && isValidGoType(tv.Type) {
			if isHTTPServerType(tv.Type) {
				return true
			}
		}
	}
	targetID := gb.exprTargetVarID(pf, ownerKey, recv)
	return targetID != "" && gb.httpServerVars[targetID]
}

func isHTTPServerType(t types.Type) bool {
	t = types.Unalias(t)
	for {
		ptr, ok := t.(*types.Pointer)
		if !ok {
			break
		}
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	return named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == "Server"
}

func (gb *graphBuilder) exprTargetVarID(pf *parsedFile, ownerKey string, expr ast.Expr) string {
	expr = unwrapParens(expr)
	if expr == nil {
		return ""
	}
	if isDefaultServeMuxExpr(pf, expr) {
		return "http.DefaultServeMux"
	}
	switch x := expr.(type) {
	case *ast.Ident:
		if pf.types != nil {
			if obj := lookupIdentObj(pf.types, x); obj != nil {
				if pkgVar, ok := obj.(*types.Var); ok {
					pkg := pf.pkgPath
					if pkgVar.Pkg() != nil {
						pkg = pkgVar.Pkg().Path()
					}
					if pkgVar.IsField() {
						return fmt.Sprintf("field:%s:%s:%d", pkg, pkgVar.Name(), pkgVar.Pos())
					}
					return fmt.Sprintf("obj:%s:%s:%d", pkg, pkgVar.Name(), pkgVar.Pos())
				}
			}
		}
		if ownerKey == "" || gb.pkgLevelVars[pf.pkgPath][x.Name] {
			return fmt.Sprintf("pkgvar:%s:%s", pf.pkgPath, x.Name)
		}
		return fmt.Sprintf("local:%s:%s", ownerKey, x.Name)
	case *ast.SelectorExpr:
		if x.Sel == nil {
			return ""
		}
		if pf.types != nil {
			if obj := pf.types.Uses[x.Sel]; obj != nil {
				if pkgVar, ok := obj.(*types.Var); ok {
					pkg := pf.pkgPath
					if pkgVar.Pkg() != nil {
						pkg = pkgVar.Pkg().Path()
					}
					if pkgVar.IsField() {
						return fmt.Sprintf("field:%s:%s:%d", pkg, pkgVar.Name(), pkgVar.Pos())
					}
					return fmt.Sprintf("obj:%s:%s:%d", pkg, pkgVar.Name(), pkgVar.Pos())
				}
			}
		}
		baseName := exprName(x.X)
		if baseName == "" {
			return fmt.Sprintf("sel:%s:%s", pf.pkgPath, x.Sel.Name)
		}
		return fmt.Sprintf("sel:%s:%s.%s", pf.pkgPath, baseName, x.Sel.Name)
	}
	return ""
}

func lookupIdentObj(info *types.Info, id *ast.Ident) types.Object {
	if info == nil || id == nil {
		return nil
	}
	if obj := info.Uses[id]; obj != nil {
		return obj
	}
	return info.Defs[id]
}

func isDefaultServeMuxExpr(pf *parsedFile, expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "DefaultServeMux" {
		return false
	}
	if pf.types != nil {
		if obj := pf.types.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil {
			return obj.Pkg().Path() == "net/http"
		}
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		if imp, exists := pf.imports[id.Name]; exists {
			return imp == "net/http"
		}
		return id.Name == "http"
	}
	return false
}

func isHTTPTypeConversion(pf *parsedFile, call *ast.CallExpr) bool {
	if call == nil || len(call.Args) != 1 {
		return false
	}
	pkgPath, _, sel := gbCallSigNoBuilder(pf, call)
	if sel != "HandlerFunc" && sel != "Handler" {
		return false
	}
	if pkgPath == "net/http" {
		return true
	}
	name := exprName(call.Fun)
	return name == "http.HandlerFunc" || name == "http.Handler"
}

func gbCallSigNoBuilder(pf *parsedFile, call *ast.CallExpr) (pkgPath, recvType, sel string) {
	var gb graphBuilder
	return gb.resolveCallSignature(pf, call)
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isLiteralNil(expr ast.Expr) bool {
	id, ok := unwrapParens(expr).(*ast.Ident)
	return ok && id.Name == "nil"
}

func wrapCallName(call *ast.CallExpr) string {
	if call == nil {
		return ""
	}
	fun := call.Fun
	for steps := 0; steps < 4; steps++ {
		if inner, ok := fun.(*ast.CallExpr); ok {
			fun = inner.Fun
			continue
		}
		break
	}
	return exprName(fun)
}

func (gb *graphBuilder) qualifyMiddlewareCallID(pf *parsedFile, call *ast.CallExpr, wrapName string) string {
	if call == nil {
		return "middleware:" + wrapName
	}
	fun := call.Fun
	for steps := 0; steps < 4; steps++ {
		if inner, ok := fun.(*ast.CallExpr); ok {
			fun = inner.Fun
			continue
		}
		break
	}
	return gb.qualifyMiddlewareExprID(pf, fun, wrapName)
}

func (gb *graphBuilder) qualifyMiddlewareExprID(pf *parsedFile, fun ast.Expr, wrapName string) string {
	if def := gb.resolveExprToFuncDef(pf, fun); def != nil {
		return "middleware:" + def.key
	}
	pkgPath, recvType, sel := gb.resolveCallSignature(pf, &ast.CallExpr{Fun: fun})
	if recvType != "" && sel != "" {
		return "middleware:" + recvType + "." + sel
	}
	if pkgPath != "" && sel != "" {
		return "middleware:" + pkgPath + "." + sel
	}
	return "middleware:" + wrapName
}

func isRouterConstructorCall(pf *parsedFile, call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	_, _, sel := gbCallSigNoBuilder(pf, call)
	switch sel {
	case "NewServeMux", "NewRouter", "NewMux":
		return true
	case "New", "Default":
		name := exprName(call.Fun)
		return strings.Contains(name, "gin.") || strings.Contains(name, "echo.") || strings.Contains(name, "chi.") || strings.Contains(name, "mux.")
	}
	return false
}

func (gb *graphBuilder) propagateOuterHTTPMiddleware() {
	if len(gb.outerHandlers) == 0 && len(gb.pendingRoutes) == 0 {
		return
	}

	slices.SortFunc(gb.outerHandlers, func(a, b outerHandlerSite) int {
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

	chainsByTarget := make(map[string][][]middlewareRef)
	for _, site := range gb.outerHandlers {
		if site.defaultServeMuxNil {
			steps := 0
			gb.expandTargetBinding("http.DefaultServeMux", nil, chainsByTarget, map[string]bool{}, 0, &steps)
			continue
		}
		st := &outerTraceState{
			visitedExprs:   make(map[ast.Expr]bool),
			visitedAssigns: make(map[string]bool),
			visitedFuncs:   make(map[string]bool),
			visitedParams:  make(map[string]bool),
			paramBindings:  make(map[string]boundParamExpr),
		}
		bindings := gb.resolveOuterExpr(site.pf, site.ownerKey, site.pos, site.expr, nil, 0, st)
		for _, b := range bindings {
			if b.targetMuxID == "" {
				continue
			}
			steps := 0
			gb.expandTargetBinding(b.targetMuxID, b.mws, chainsByTarget, map[string]bool{}, 0, &steps)
		}
	}

	outerMWByTarget := make(map[string][]middlewareRef, len(chainsByTarget))
	for targetID, chains := range chainsByTarget {
		effective := intersectMiddlewareChains(chains)
		if len(effective) > 0 {
			outerMWByTarget[targetID] = effective
		}
	}

	for _, route := range gb.pendingRoutes {
		var combined []middlewareRef
		if outer := outerMWByTarget[route.recvVarID]; len(outer) > 0 {
			combined = append(combined, outer...)
		}
		combined = append(combined, route.localMW...)
		combined = dedupMiddlewareRefs(combined)
		for _, mw := range combined {
			gb.addNode(graph.Node{
				ID:        mw.id,
				Layer:     graph.LayerMiddleware,
				Kind:      "middleware",
				Name:      mw.name,
				File:      mw.file,
				StartLine: mw.line,
				EndLine:   mw.line,
				Controls:  mw.controls,
			})
		}
		gb.linkEntrypointTarget(route.entryID, route.pf, route.targetExpr, combined)
	}
}

func (gb *graphBuilder) expandTargetBinding(targetID string, mws []middlewareRef, out map[string][][]middlewareRef, visited map[string]bool, depth int, steps *int) {
	if targetID == "" || depth > maxWrapperDepth || visited[targetID] || *steps >= maxExpandSteps {
		return
	}
	*steps++
	visited[targetID] = true
	defer delete(visited, targetID)

	out[targetID] = append(out[targetID], append([]middlewareRef(nil), mws...))

	for _, paramID := range gb.passedRouterArgs[targetID] {
		gb.expandTargetBinding(paramID, mws, out, visited, depth+1, steps)
	}
	for _, child := range gb.muxChildLinks[targetID] {
		childMW := append([]middlewareRef(nil), mws...)
		childMW = append(childMW, child.mws...)
		gb.expandTargetBinding(child.childID, childMW, out, visited, depth+1, steps)
	}
}

func intersectMiddlewareChains(chains [][]middlewareRef) []middlewareRef {
	if len(chains) == 0 {
		return nil
	}
	if len(chains) == 1 {
		return append([]middlewareRef(nil), chains[0]...)
	}
	common := make(map[string]bool, len(chains[0]))
	for _, mw := range chains[0] {
		common[mw.id] = true
	}
	for _, ch := range chains[1:] {
		present := make(map[string]bool, len(ch))
		for _, mw := range ch {
			present[mw.id] = true
		}
		for id := range common {
			if !present[id] {
				delete(common, id)
			}
		}
	}
	if len(common) == 0 {
		return nil
	}
	var out []middlewareRef
	for _, mw := range chains[0] {
		if common[mw.id] {
			out = append(out, mw)
		}
	}
	return out
}

func dedupMiddlewareRefs(in []middlewareRef) []middlewareRef {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]middlewareRef, 0, len(in))
	for _, mw := range in {
		if mw.id == "" || seen[mw.id] {
			continue
		}
		seen[mw.id] = true
		out = append(out, mw)
	}
	return out
}

func (gb *graphBuilder) resolveOuterExpr(pf *parsedFile, ownerKey string, pos token.Pos, expr ast.Expr, chain []middlewareRef, depth int, st *outerTraceState) []outerBinding {
	expr = unwrapParens(expr)
	if expr == nil || st.steps >= maxWrapperExprSteps || st.visitedExprs[expr] {
		return nil
	}
	st.visitedExprs[expr] = true
	defer delete(st.visitedExprs, expr)
	st.steps++

	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		return gb.resolveOuterExpr(pf, ownerKey, pos, u.X, chain, depth, st)
	}

	if isDefaultServeMuxExpr(pf, expr) {
		return []outerBinding{{targetMuxID: "http.DefaultServeMux", mws: chain}}
	}

	if call, ok := expr.(*ast.CallExpr); ok {
		if isHTTPTypeConversion(pf, call) {
			return gb.resolveOuterExpr(pf, ownerKey, pos, call.Args[0], chain, depth, st)
		}
		if isRouterConstructorCall(pf, call) {
			return nil
		}

		// Check if call wraps a handler/mux argument.
		if innerArg := gb.pickWrappedHandlerArg(pf, ownerKey, call, pos); innerArg != nil {
			if depth >= maxWrapperDepth {
				// Fail closed: locate target muxes inside deep chain without propagating truncated/over-depth guards.
				return gb.discoverTargetMuxesFailClosed(pf, ownerKey, pos, innerArg, st)
			}
			// If resolving to an intra-repo transparent wrapper helper (returning param or wrapped param directly
			// without creating an http.HandlerFunc closure), follow all its return paths instead of assuming atomic guard.
			if def := gb.resolveCallToFuncDef(pf, call); def != nil && gb.isTransparentWrapperFunc(def) && !st.visitedFuncs[def.key] {
				return gb.traceTransparentWrapperCall(pf, ownerKey, pos, call, def, chain, depth, st)
			}

			wrapName := wrapCallName(call)
			if wrapName == "" {
				// Unresolved or inline closure wrapper (e.g. func(next http.Handler) http.Handler { ... }(mux)):
				// do not drop target mux; fail closed with empty controls from this opaque layer.
				return gb.resolveOuterExpr(pf, ownerKey, pos, innerArg, chain, depth+1, st)
			}
			wLine := pf.fset.Position(call.Pos()).Line
			controls := classifyControl(wrapName, gb.cfg)
			if def := gb.resolveCallToFuncDef(pf, call); def != nil && def.decl.Body != nil {
				controls = append(controls, gb.collectMiddlewareWrapperGuardControls(def.pf, def.decl.Body)...)
			}
			controls = dedupControls(controls)
			mwID := gb.qualifyMiddlewareCallID(pf, call, wrapName)
			mwRef := middlewareRef{
				id:       mwID,
				name:     wrapName,
				file:     pf.relPath,
				line:     wLine,
				controls: controls,
			}
			gb.addNode(graph.Node{
				ID:        mwRef.id,
				Layer:     graph.LayerMiddleware,
				Kind:      "middleware",
				Name:      mwRef.name,
				File:      mwRef.file,
				StartLine: mwRef.line,
				EndLine:   mwRef.line,
				Controls:  mwRef.controls,
			})
			nextChain := append(append([]middlewareRef(nil), chain...), mwRef)
			return gb.resolveOuterExpr(pf, ownerKey, pos, innerArg, nextChain, depth+1, st)
		}

		// Otherwise check if call invokes an intra-repo helper returning a mux/handler.
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && !st.visitedFuncs[def.key] {
			st.visitedFuncs[def.key] = true
			defer delete(st.visitedFuncs, def.key)

			var results []outerBinding
			for _, ret := range gb.returnsByFunc[def.key] {
				results = append(results, gb.resolveOuterExpr(ret.pf, def.key, ret.pos, ret.expr, chain, depth, st)...)
			}
			return results
		}

		// Unresolved call wrapping a known mux/handler arg -> fail-closed discovery.
		return gb.discoverTargetMuxesFailClosed(pf, ownerKey, call.Pos(), call, st)
	}

	targetID := gb.exprTargetVarID(pf, ownerKey, expr)
	if targetID == "" {
		return nil
	}

	// Follow parameter binding when inside a transparent wrapper helper or cross-function setter.
	if bound, ok := st.paramBindings[targetID]; ok {
		return gb.resolveOuterExpr(bound.pf, bound.ownerKey, bound.pos, bound.expr, chain, depth, st)
	}
	if callers := gb.paramPassedFrom[targetID]; len(callers) > 0 && !st.visitedParams[targetID] {
		st.visitedParams[targetID] = true
		defer delete(st.visitedParams, targetID)
		var pRes []outerBinding
		for _, c := range callers {
			pRes = append(pRes, gb.resolveOuterExpr(c.pf, c.ownerKey, c.pos, c.expr, chain, depth, st)...)
		}
		if len(pRes) > 0 {
			return pRes
		}
	}

	var results []outerBinding
	hasRoutes := gb.routerTargets[targetID] || len(gb.passedRouterArgs[targetID]) > 0 || len(gb.muxChildLinks[targetID]) > 0
	if hasRoutes {
		results = append(results, outerBinding{targetMuxID: targetID, mws: chain})
	}

	var exprRecvID string
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		exprRecvID = gb.exprTargetVarID(pf, ownerKey, sel.X)
	}

	assigns := gb.assignmentsByTarget[targetID]
	var localCandidates []assignmentSite
	foundUncondLocal := false
	for i := len(assigns) - 1; i >= 0; i-- {
		a := assigns[i]
		if a.ownerKey != ownerKey || a.pf.relPath != pf.relPath || a.pos >= pos {
			continue
		}
		if strings.HasPrefix(targetID, "field:") && exprRecvID != "" && a.recvID != "" && a.recvID != exprRecvID {
			continue
		}
		assignKey := fmt.Sprintf("%s@%s:%d", targetID, a.pf.relPath, a.pos)
		if st.visitedAssigns[assignKey] {
			continue
		}
		localCandidates = append(localCandidates, a)
		if !a.conditional {
			foundUncondLocal = true
			break
		}
	}

	for _, cand := range localCandidates {
		results = append(results, gb.followAssignmentSite(targetID, hasRoutes, cand, chain, depth, st)...)
	}
	if foundUncondLocal {
		return results
	}

	if strings.HasPrefix(targetID, "field:") || strings.HasPrefix(targetID, "pkgvar:") || strings.HasPrefix(targetID, "obj:") || strings.HasPrefix(targetID, "sel:") {
		followed := 0
		for i := len(assigns) - 1; i >= 0 && followed < 8; i-- {
			a := assigns[i]
			if a.ownerKey == ownerKey && a.pf.relPath == pf.relPath {
				continue
			}
			followed++
			results = append(results, gb.followAssignmentSite(targetID, hasRoutes, a, chain, depth, st)...)
		}
	}

	return results
}

func (gb *graphBuilder) followAssignmentSite(targetID string, hasRoutes bool, cand assignmentSite, chain []middlewareRef, depth int, st *outerTraceState) []outerBinding {
	assignKey := fmt.Sprintf("%s@%s:%d", targetID, cand.pf.relPath, cand.pos)
	if st.visitedAssigns[assignKey] {
		return nil
	}
	st.visitedAssigns[assignKey] = true
	defer delete(st.visitedAssigns, assignKey)

	if isRouterConstructorCallExpr(cand.pf, cand.rhs) {
		if !hasRoutes {
			return []outerBinding{{targetMuxID: targetID, mws: chain}}
		}
		return nil
	}
	return gb.resolveOuterExpr(cand.pf, cand.ownerKey, cand.pos, cand.rhs, chain, depth, st)
}

func (gb *graphBuilder) discoverTargetMuxesFailClosed(pf *parsedFile, ownerKey string, pos token.Pos, expr ast.Expr, st *outerTraceState) []outerBinding {
	seenMux := make(map[string]bool)
	visitedTargets := make(map[string]bool)
	var out []outerBinding
	gb.discoverTargetMuxesRec(pf, ownerKey, pos, expr, st, seenMux, visitedTargets, 0, &out)
	return out
}

func (gb *graphBuilder) discoverTargetMuxesRec(
	pf *parsedFile,
	ownerKey string,
	pos token.Pos,
	expr ast.Expr,
	st *outerTraceState,
	seenMux map[string]bool,
	visitedTargets map[string]bool,
	depth int,
	out *[]outerBinding,
) {
	if expr == nil || depth > maxWrapperExprSteps || st.steps >= maxWrapperExprSteps {
		return
	}
	expr = unwrapParens(expr)
	if st.visitedExprs[expr] {
		return
	}
	st.visitedExprs[expr] = true
	defer delete(st.visitedExprs, expr)
	st.steps++

	if isDefaultServeMuxExpr(pf, expr) {
		if !seenMux["http.DefaultServeMux"] {
			seenMux["http.DefaultServeMux"] = true
			*out = append(*out, outerBinding{targetMuxID: "http.DefaultServeMux", mws: nil})
		}
		return
	}

	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		gb.discoverTargetMuxesRec(pf, ownerKey, pos, u.X, st, seenMux, visitedTargets, depth+1, out)
		return
	}

	if call, ok := expr.(*ast.CallExpr); ok {
		for _, arg := range call.Args {
			gb.discoverTargetMuxesRec(pf, ownerKey, pos, arg, st, seenMux, visitedTargets, depth+1, out)
		}
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && !st.visitedFuncs[def.key] {
			st.visitedFuncs[def.key] = true
			defer delete(st.visitedFuncs, def.key)
			for _, ret := range gb.returnsByFunc[def.key] {
				gb.discoverTargetMuxesRec(ret.pf, def.key, ret.pos, ret.expr, st, seenMux, visitedTargets, depth+1, out)
			}
		}
		return
	}

	targetID := gb.exprTargetVarID(pf, ownerKey, expr)
	if targetID == "" {
		return
	}
	if bound, ok := st.paramBindings[targetID]; ok {
		gb.discoverTargetMuxesRec(bound.pf, bound.ownerKey, bound.pos, bound.expr, st, seenMux, visitedTargets, depth+1, out)
		return
	}
	if callers := gb.paramPassedFrom[targetID]; len(callers) > 0 && !st.visitedParams[targetID] {
		st.visitedParams[targetID] = true
		for _, c := range callers {
			gb.discoverTargetMuxesRec(c.pf, c.ownerKey, c.pos, c.expr, st, seenMux, visitedTargets, depth+1, out)
		}
		delete(st.visitedParams, targetID)
	}
	if (gb.routerTargets[targetID] || len(gb.passedRouterArgs[targetID]) > 0 || len(gb.muxChildLinks[targetID]) > 0) && !seenMux[targetID] {
		seenMux[targetID] = true
		*out = append(*out, outerBinding{targetMuxID: targetID, mws: nil})
	}
	if visitedTargets[targetID] {
		return
	}
	visitedTargets[targetID] = true

	var exprRecvID string
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		exprRecvID = gb.exprTargetVarID(pf, ownerKey, sel.X)
	}
	assigns := gb.assignmentsByTarget[targetID]
	for i := len(assigns) - 1; i >= 0; i-- {
		a := assigns[i]
		if a.ownerKey == ownerKey && a.pf.relPath == pf.relPath && a.pos >= pos {
			continue
		}
		if strings.HasPrefix(targetID, "field:") && a.ownerKey == ownerKey && exprRecvID != "" && a.recvID != "" && a.recvID != exprRecvID {
			continue
		}
		assignKey := fmt.Sprintf("disc:%s@%s:%d", targetID, a.pf.relPath, a.pos)
		if st.visitedAssigns[assignKey] {
			continue
		}
		st.visitedAssigns[assignKey] = true
		gb.discoverTargetMuxesRec(a.pf, a.ownerKey, a.pos, a.rhs, st, seenMux, visitedTargets, depth+1, out)
		delete(st.visitedAssigns, assignKey)
		if a.ownerKey == ownerKey && a.pf.relPath == pf.relPath && !a.conditional {
			break
		}
	}
}

func (gb *graphBuilder) isTransparentWrapperFunc(def *funcDef) bool {
	if def == nil || def.decl.Type == nil {
		return false
	}
	// Never bypass a function whose own name matches a built-in/custom security control.
	if len(classifyControl(def.name, gb.cfg)) > 0 {
		return false
	}
	rets := gb.returnsByFunc[def.key]
	if len(rets) == 0 {
		return false
	}
	slots := flattenParamSlots(def.decl.Type.Params)
	paramNames := make(map[string]bool)
	for _, s := range slots {
		if s.ident != nil && s.ident.Name != "_" {
			paramNames[s.ident.Name] = true
		}
	}
	if len(paramNames) == 0 {
		return false
	}
	// If any return creates an inline FuncLit (http.HandlerFunc(func(...) { ... })), treat as real middleware.
	for _, r := range rets {
		var hasFuncLit bool
		ast.Inspect(r.expr, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				hasFuncLit = true
				return false
			}
			return true
		})
		if hasFuncLit {
			return false
		}
	}
	// Treat as transparent only when it branches across multiple returns (e.g. `if dev { return mux }; return mw(mux)`)
	// or delegates by calling another wrapper around the param (`return mw(mux)`), never a single stub `return next`.
	var touchesParam, wrapsParamInCall bool
	for _, r := range rets {
		ast.Inspect(r.expr, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && paramNames[id.Name] {
				touchesParam = true
			}
			if c, ok := n.(*ast.CallExpr); ok {
				for _, arg := range c.Args {
					if id, ok := unwrapParens(arg).(*ast.Ident); ok && paramNames[id.Name] {
						wrapsParamInCall = true
					}
				}
			}
			return true
		})
	}
	if !touchesParam {
		return false
	}
	return len(rets) >= 2 || wrapsParamInCall
}

func (gb *graphBuilder) traceTransparentWrapperCall(pf *parsedFile, ownerKey string, pos token.Pos, call *ast.CallExpr, def *funcDef, chain []middlewareRef, depth int, st *outerTraceState) []outerBinding {
	st.visitedFuncs[def.key] = true
	defer delete(st.visitedFuncs, def.key)

	slots := flattenParamSlots(def.decl.Type.Params)
	var addedKeys []string
	for i, slot := range slots {
		if i >= len(call.Args) || slot.ident == nil || slot.ident.Name == "_" {
			continue
		}
		paramID := gb.exprTargetVarID(def.pf, def.key, slot.ident)
		if paramID != "" {
			st.paramBindings[paramID] = boundParamExpr{
				pf:       pf,
				ownerKey: ownerKey,
				pos:      pos,
				expr:     call.Args[i],
			}
			addedKeys = append(addedKeys, paramID)
		}
	}
	defer func() {
		for _, k := range addedKeys {
			delete(st.paramBindings, k)
		}
	}()

	var results []outerBinding
	for _, ret := range gb.returnsByFunc[def.key] {
		results = append(results, gb.resolveOuterExpr(ret.pf, def.key, ret.pos, ret.expr, chain, depth, st)...)
	}
	return results
}

func (gb *graphBuilder) collectMiddlewareWrapperGuardControls(pf *parsedFile, body *ast.BlockStmt) []string {
	if body == nil {
		return nil
	}
	var out []string
	for _, stmt := range body.List {
		out = append(out, gb.collectGuardStmtControls(pf, stmt)...)
		if ret, ok := stmt.(*ast.ReturnStmt); ok {
			for _, res := range ret.Results {
				ast.Inspect(res, func(n ast.Node) bool {
					if fl, ok := n.(*ast.FuncLit); ok && fl.Body != nil {
						for _, innerStmt := range fl.Body.List {
							out = append(out, gb.collectGuardStmtControls(pf, innerStmt)...)
						}
						return false
					}
					return true
				})
			}
		}
	}
	return dedupControls(out)
}

func isRouterConstructorCallExpr(pf *parsedFile, expr ast.Expr) bool {
	call, ok := unwrapParens(expr).(*ast.CallExpr)
	return ok && isRouterConstructorCall(pf, call)
}

func (gb *graphBuilder) pickWrappedHandlerArg(pf *parsedFile, ownerKey string, call *ast.CallExpr, pos token.Pos) ast.Expr {
	if call == nil || len(call.Args) == 0 {
		return nil
	}

	if def := gb.resolveCallToFuncDef(pf, call); def != nil && def.decl.Type != nil {
		slots := flattenParamSlots(def.decl.Type.Params)
		var handlerParamIndices []int
		for i, slot := range slots {
			if isHandlerOrRouterASTType(slot.typ) {
				handlerParamIndices = append(handlerParamIndices, i)
			}
		}
		if len(slots) > 0 && len(handlerParamIndices) == 0 {
			hasHandlerTypedArg := false
			for _, arg := range call.Args {
				if gb.isLikelyHandlerExpr(pf, ownerKey, pos, arg, 0) {
					hasHandlerTypedArg = true
					break
				}
			}
			if !hasHandlerTypedArg {
				return nil
			}
		}
		for _, idx := range handlerParamIndices {
			if idx < len(call.Args) && !isLiteralNil(call.Args[idx]) {
				return call.Args[idx]
			}
		}
	}

	for _, arg := range call.Args {
		if gb.isLikelyHandlerExpr(pf, ownerKey, pos, arg, 0) {
			return arg
		}
	}

	if len(call.Args) == 1 && !isLiteralNil(call.Args[0]) && !isBasicLiteralExpr(call.Args[0]) {
		wrapName := wrapCallName(call)
		if len(classifyControl(wrapName, gb.cfg)) > 0 || looksLikeMiddlewareName(wrapName) {
			return call.Args[0]
		}
	}
	return nil
}

func (gb *graphBuilder) isLikelyHandlerExpr(pf *parsedFile, ownerKey string, pos token.Pos, expr ast.Expr, depth int) bool {
	if expr == nil || depth > 4 {
		return false
	}
	expr = unwrapParens(expr)
	if isLiteralNil(expr) || isBasicLiteralExpr(expr) {
		return false
	}
	if isDefaultServeMuxExpr(pf, expr) {
		return true
	}
	if _, ok := expr.(*ast.FuncLit); ok {
		return true
	}

	if pf.types != nil {
		if tv, ok := pf.types.Types[expr]; ok && isValidGoType(tv.Type) {
			if typeImplementsHTTPHandler(tv.Type) {
				return true
			}
		}
	}

	targetID := gb.exprTargetVarID(pf, ownerKey, expr)
	if targetID != "" {
		if gb.routerTargets[targetID] || len(gb.passedRouterArgs[targetID]) > 0 || len(gb.muxChildLinks[targetID]) > 0 {
			return true
		}
		for _, a := range gb.assignmentsByTarget[targetID] {
			isLocalBefore := a.ownerKey == ownerKey && a.pf.relPath == pf.relPath && a.pos < pos
			isCrossField := strings.HasPrefix(targetID, "field:") || strings.HasPrefix(targetID, "pkgvar:") || strings.HasPrefix(targetID, "sel:")
			if isLocalBefore || isCrossField {
				if isRouterConstructorCallExpr(a.pf, a.rhs) {
					return true
				}
				if gb.isLikelyHandlerExpr(a.pf, a.ownerKey, a.pos, a.rhs, depth+1) {
					return true
				}
			}
		}
	}

	if call, ok := expr.(*ast.CallExpr); ok {
		if isHTTPTypeConversion(pf, call) || isRouterConstructorCall(pf, call) {
			return true
		}
		for _, arg := range call.Args {
			if gb.isLikelyHandlerExpr(pf, ownerKey, pos, arg, depth+1) {
				return true
			}
		}
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && def.decl.Type != nil && def.decl.Type.Results != nil {
			for _, field := range def.decl.Type.Results.List {
				if isHandlerOrRouterASTType(field.Type) {
					return true
				}
			}
		}
	}
	return false
}

func typeImplementsHTTPHandler(t types.Type) bool {
	if t == nil {
		return false
	}
	t = types.Unalias(t)
	if named, ok := t.(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
		if named.Obj().Pkg().Path() == "net/http" && (named.Obj().Name() == "Handler" || named.Obj().Name() == "HandlerFunc") {
			return true
		}
	}
	mset := types.NewMethodSet(t)
	for i := 0; i < mset.Len(); i++ {
		if mset.At(i).Obj().Name() == "ServeHTTP" {
			return true
		}
	}
	if _, isPtr := t.(*types.Pointer); !isPtr {
		pmset := types.NewMethodSet(types.NewPointer(t))
		for i := 0; i < pmset.Len(); i++ {
			if pmset.At(i).Obj().Name() == "ServeHTTP" {
				return true
			}
		}
	}
	return false
}

func isHandlerOrRouterASTType(expr ast.Expr) bool {
	name := strings.ToLower(exprTypeName(expr))
	return name == "http.handler" || name == "http.handlerfunc" || name == "http.servemux" ||
		strings.HasSuffix(name, ".router") || strings.HasSuffix(name, ".mux") || strings.HasSuffix(name, ".engine")
}

func isBasicLiteralExpr(expr ast.Expr) bool {
	_, ok := unwrapParens(expr).(*ast.BasicLit)
	return ok
}

func looksLikeMiddlewareName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "middleware") ||
		strings.Contains(lower, "require") ||
		strings.Contains(lower, "with") ||
		strings.Contains(lower, "wrap") ||
		strings.Contains(lower, "guard") ||
		strings.Contains(lower, "protect") ||
		strings.Contains(lower, "limit")
}

type paramSlot struct {
	ident *ast.Ident
	typ   ast.Expr
}

func flattenParamSlots(fl *ast.FieldList) []paramSlot {
	if fl == nil {
		return nil
	}
	var out []paramSlot
	for _, field := range fl.List {
		if len(field.Names) == 0 {
			out = append(out, paramSlot{typ: field.Type})
			continue
		}
		for _, id := range field.Names {
			out = append(out, paramSlot{ident: id, typ: field.Type})
		}
	}
	return out
}
