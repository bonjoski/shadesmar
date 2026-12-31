package golang

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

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
