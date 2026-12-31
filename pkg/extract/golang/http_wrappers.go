package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"slices"
	"strings"
)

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
		return gb.resolveOuterCallExpr(pf, ownerKey, pos, call, chain, depth, st)
	}

	targetID := gb.exprTargetVarID(pf, ownerKey, expr)
	if targetID == "" {
		return nil
	}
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
	return gb.resolveOuterVarAssignments(pf, ownerKey, pos, expr, targetID, chain, depth, st)
}

func (gb *graphBuilder) resolveOuterCallExpr(pf *parsedFile, ownerKey string, pos token.Pos, call *ast.CallExpr, chain []middlewareRef, depth int, st *outerTraceState) []outerBinding {
	if isHTTPTypeConversion(pf, call) {
		return gb.resolveOuterExpr(pf, ownerKey, pos, call.Args[0], chain, depth, st)
	}
	if isRouterConstructorCall(pf, call) {
		return nil
	}
	if innerArg := gb.pickWrappedHandlerArg(pf, ownerKey, call, pos); innerArg != nil {
		if depth >= maxWrapperDepth {
			return gb.discoverTargetMuxesFailClosed(pf, ownerKey, pos, innerArg, st)
		}
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && gb.isTransparentWrapperFunc(def) && !st.visitedFuncs[def.key] {
			return gb.traceTransparentWrapperCall(pf, ownerKey, pos, call, def, chain, depth, st)
		}
		wrapName := wrapCallName(call)
		if wrapName == "" {
			return gb.resolveOuterExpr(pf, ownerKey, pos, innerArg, chain, depth+1, st)
		}
		controls := classifyControl(wrapName, gb.cfg)
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && def.decl.Body != nil {
			controls = append(controls, gb.collectMiddlewareWrapperGuardControls(def.pf, def.decl.Body)...)
		}
		mwRef := middlewareRef{
			id:       gb.qualifyMiddlewareCallID(pf, call, wrapName),
			name:     wrapName,
			file:     pf.relPath,
			line:     pf.fset.Position(call.Pos()).Line,
			controls: dedupControls(controls),
		}
		nextChain := append(append([]middlewareRef(nil), chain...), mwRef)
		return gb.resolveOuterExpr(pf, ownerKey, pos, innerArg, nextChain, depth+1, st)
	}
	if def := gb.resolveCallToFuncDef(pf, call); def != nil && !st.visitedFuncs[def.key] {
		st.visitedFuncs[def.key] = true
		defer delete(st.visitedFuncs, def.key)
		var results []outerBinding
		for _, ret := range gb.returnsByFunc[def.key] {
			results = append(results, gb.resolveOuterExpr(ret.pf, def.key, ret.pos, ret.expr, chain, depth, st)...)
		}
		return results
	}
	return gb.discoverTargetMuxesFailClosed(pf, ownerKey, call.Pos(), call, st)
}

func (gb *graphBuilder) resolveOuterVarAssignments(pf *parsedFile, ownerKey string, pos token.Pos, expr ast.Expr, targetID string, chain []middlewareRef, depth int, st *outerTraceState) []outerBinding {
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
