package golang

import (
	"fmt"
	"go/ast"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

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
