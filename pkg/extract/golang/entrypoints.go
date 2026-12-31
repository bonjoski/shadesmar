package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

type middlewareRef struct {
	id       string
	name     string
	file     string
	line     int
	controls []string
}

func cloneMWMap(in map[string][]middlewareRef) map[string][]middlewareRef {
	out := make(map[string][]middlewareRef, len(in))
	for k, v := range in {
		out[k] = append([]middlewareRef(nil), v...)
	}
	return out
}

func callReceiverKey(call *ast.CallExpr) string {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return exprName(sel.X)
	}
	return ""
}

func firstFuncLitParamName(fn *ast.FuncLit) string {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return ""
	}
	if len(fn.Type.Params.List[0].Names) > 0 {
		return fn.Type.Params.List[0].Names[0].Name
	}
	return ""
}

func (gb *graphBuilder) scanEntrypointsInBlock(pf *parsedFile, owner *ast.FuncDecl, block *ast.BlockStmt, routePrefix string, inherited map[string][]middlewareRef) {
	if block == nil {
		return
	}
	mwByRecv := cloneMWMap(inherited)
	flagSetFound := false

	for _, stmt := range block.List {
		switch s := stmt.(type) {
		case *ast.BlockStmt:
			gb.scanEntrypointsInBlock(pf, owner, s, routePrefix, mwByRecv)
		case *ast.IfStmt:
			gb.scanEntrypointsInBlock(pf, owner, s.Body, routePrefix, mwByRecv)
			if elseBlock, ok := s.Else.(*ast.BlockStmt); ok {
				gb.scanEntrypointsInBlock(pf, owner, elseBlock, routePrefix, mwByRecv)
			}
		default:
			gb.inspectStmtForEntrypoints(pf, owner, stmt, routePrefix, mwByRecv, &flagSetFound)
		}
	}
}

func (gb *graphBuilder) inspectStmtForEntrypoints(pf *parsedFile, owner *ast.FuncDecl, node ast.Node, routePrefix string, mwByRecv map[string][]middlewareRef, flagSetFound *bool) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if gb.tryExtractCobraCommand(pf, x, nil) {
				return false
			}
		case *ast.CallExpr:
			return gb.inspectCallForEntrypoint(pf, owner, x, routePrefix, mwByRecv, flagSetFound)
		}
		return true
	})
}

func (gb *graphBuilder) inspectCallForEntrypoint(pf *parsedFile, owner *ast.FuncDecl, x *ast.CallExpr, routePrefix string, mwByRecv map[string][]middlewareRef, flagSetFound *bool) bool {
	pkgPath, recvType, sel := gb.resolveCallSignature(pf, x)
	recvKey := callReceiverKey(x)

	if sel == "Use" && len(x.Args) > 0 && recvKey != "" {
		gb.recordRouterUseMiddleware(pf, x, recvKey, mwByRecv)
		return true
	}
	if (sel == "Route" || sel == "Group") && len(x.Args) > 0 {
		if gb.inspectRouterSubgroup(pf, owner, x, sel, routePrefix, recvKey, mwByRecv) {
			return false
		}
	}
	if sel == "Mount" && len(x.Args) >= 2 {
		gb.recordRouterMount(pf, owner, x)
		return false
	}
	if gb.tryExtractHTTPRoute(pf, owner, x, pkgPath, recvType, sel, routePrefix, mwByRecv[recvKey]) {
		return false
	}
	if gb.tryExtractGRPCServer(pf, x, sel, nil) {
		return false
	}
	if gb.tryExtractMCPTool(pf, x, sel, nil) {
		return false
	}
	if (pkgPath == "flag" || strings.HasSuffix(recvType, "FlagSet")) && (sel == "NewFlagSet" || sel == "Parse") && owner != nil && !*flagSetFound {
		*flagSetFound = true
		cmdName := owner.Name.Name
		if sel == "NewFlagSet" && len(x.Args) > 0 {
			if s, ok := stringLitValue(x.Args[0]); ok && s != "" {
				cmdName = s
			}
		}
		gb.emitCLIEntrypoint(pf, cmdName, pf.fset.Position(x.Pos()).Line, owner, nil, nil)
	}
	return true
}

func (gb *graphBuilder) recordRouterUseMiddleware(pf *parsedFile, x *ast.CallExpr, recvKey string, mwByRecv map[string][]middlewareRef) {
	for _, arg := range x.Args {
		mwName := exprName(arg)
		if mwName == "" {
			continue
		}
		mwByRecv[recvKey] = append(mwByRecv[recvKey], middlewareRef{
			id:       gb.qualifyMiddlewareExprID(pf, arg, mwName),
			name:     mwName,
			file:     pf.relPath,
			line:     pf.fset.Position(arg.Pos()).Line,
			controls: classifyControl(mwName, gb.cfg),
		})
	}
}

func (gb *graphBuilder) inspectRouterSubgroup(pf *parsedFile, owner *ast.FuncDecl, x *ast.CallExpr, sel, routePrefix, recvKey string, mwByRecv map[string][]middlewareRef) bool {
	subPrefix := routePrefix
	var bodyFn *ast.FuncLit
	if sel == "Route" && len(x.Args) >= 2 {
		if p, ok := stringLitValue(x.Args[0]); ok {
			subPrefix = joinRoutePrefix(routePrefix, p)
		}
		bodyFn, _ = x.Args[1].(*ast.FuncLit)
	} else if sel == "Group" {
		if lit, ok := x.Args[0].(*ast.FuncLit); ok {
			bodyFn = lit
		} else if len(x.Args) >= 2 {
			if p, ok := stringLitValue(x.Args[0]); ok {
				subPrefix = joinRoutePrefix(routePrefix, p)
			}
			bodyFn, _ = x.Args[1].(*ast.FuncLit)
		}
	}
	if bodyFn == nil {
		return false
	}
	subMW := cloneMWMap(mwByRecv)
	if paramName := firstFuncLitParamName(bodyFn); paramName != "" && recvKey != "" {
		subMW[paramName] = append([]middlewareRef(nil), mwByRecv[recvKey]...)
	}
	if selExpr, ok := x.Fun.(*ast.SelectorExpr); ok && bodyFn.Type != nil && bodyFn.Type.Params != nil && len(bodyFn.Type.Params.List) > 0 && len(bodyFn.Type.Params.List[0].Names) > 0 {
		ownerKey := ownerFuncKey(pf, owner)
		parentID := gb.exprTargetVarID(pf, ownerKey, selExpr.X)
		childID := gb.exprTargetVarID(pf, ownerKey, bodyFn.Type.Params.List[0].Names[0])
		if parentID != "" && childID != "" && parentID != childID {
			gb.muxChildLinks[parentID] = append(gb.muxChildLinks[parentID], muxChildLink{childID: childID})
		}
	}
	gb.scanEntrypointsInBlock(pf, owner, bodyFn.Body, subPrefix, subMW)
	return true
}

func (gb *graphBuilder) recordRouterMount(pf *parsedFile, owner *ast.FuncDecl, x *ast.CallExpr) {
	selExpr, ok := x.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	ownerKey := ownerFuncKey(pf, owner)
	parentID := gb.exprTargetVarID(pf, ownerKey, selExpr.X)
	subExpr, subMW, truncated := gb.unwrapInlineMiddlewareChain(pf, ownerKey, x.Args[len(x.Args)-1])
	subID := gb.exprTargetVarID(pf, ownerKey, subExpr)
	if parentID != "" && subID != "" && parentID != subID {
		if truncated {
			subMW = nil
		}
		gb.muxChildLinks[parentID] = append(gb.muxChildLinks[parentID], muxChildLink{childID: subID, mws: subMW})
	}
}

func ownerFuncKey(pf *parsedFile, owner *ast.FuncDecl) string {
	if owner == nil || owner.Name == nil {
		return ""
	}
	return makeFuncKey(pf.pkgPath, receiverTypeName(owner.Recv), owner.Name.Name)
}

func isValidHTTPMethodToken(s string) bool {
	switch s {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

func (gb *graphBuilder) unwrapInlineMiddlewareChain(pf *parsedFile, ownerKey string, targetExpr ast.Expr) (ast.Expr, []middlewareRef, bool) {
	var chain []middlewareRef
	var truncated bool
	for steps := 0; steps < maxWrapperExprSteps; steps++ {
		targetExpr = unwrapParens(targetExpr)
		wrapCall, isCall := targetExpr.(*ast.CallExpr)
		if !isCall || len(wrapCall.Args) == 0 {
			break
		}
		if isHTTPTypeConversion(pf, wrapCall) {
			targetExpr = wrapCall.Args[0]
			continue
		}
		wrapName := wrapCallName(wrapCall)
		if wrapName == "" {
			break
		}
		nextArg := gb.pickInlineWrappedArg(pf, ownerKey, wrapCall)
		if nextArg == nil {
			break
		}
		if len(chain) >= maxWrapperDepth {
			// Exceeded wrapper depth cap: continue peeling to the underlying handler without adding over-depth middleware guards.
			truncated = true
			targetExpr = nextArg
			continue
		}
		wLine := pf.fset.Position(wrapCall.Pos()).Line
		controls := classifyControl(wrapName, gb.cfg)
		mwID := gb.qualifyMiddlewareCallID(pf, wrapCall, wrapName)
		chain = append(chain, middlewareRef{
			id:       mwID,
			name:     wrapName,
			file:     pf.relPath,
			line:     wLine,
			controls: controls,
		})
		targetExpr = nextArg
	}
	return targetExpr, chain, truncated
}

func (gb *graphBuilder) pickInlineWrappedArg(pf *parsedFile, ownerKey string, call *ast.CallExpr) ast.Expr {
	if call == nil || len(call.Args) == 0 {
		return nil
	}
	if len(call.Args) == 1 {
		if def := gb.resolveCallToFuncDef(pf, call); def != nil && def.decl.Type != nil {
			slots := flattenParamSlots(def.decl.Type.Params)
			if len(slots) > 0 && !isHandlerOrRouterASTType(slots[0].typ) && !gb.isLikelyHandlerExpr(pf, ownerKey, call.Pos(), call.Args[0], 0) {
				return nil
			}
		}
		return call.Args[0]
	}
	return gb.pickWrappedHandlerArg(pf, ownerKey, call, call.Pos())
}

func (gb *graphBuilder) routeReceiverVarID(pf *parsedFile, ownerKey string, call *ast.CallExpr, pkgPath, recvType, sel string) string {
	if recvType == "" && (pkgPath == "net/http" || (pkgPath == "" && callReceiverKey(call) == "http")) && (sel == "Handle" || sel == "HandleFunc") {
		return "http.DefaultServeMux"
	}
	if selExpr, ok := call.Fun.(*ast.SelectorExpr); ok {
		return gb.exprTargetVarID(pf, ownerKey, selExpr.X)
	}
	return ""
}

func (gb *graphBuilder) tryExtractHTTPRoute(pf *parsedFile, owner *ast.FuncDecl, call *ast.CallExpr, pkgPath, recvType, sel, routePrefix string, mws []middlewareRef) bool {
	verb, ok := isHTTPVerbMethod(sel)
	if !ok || len(call.Args) < 2 {
		return false
	}

	var pattern string
	var handlerArg ast.Expr
	if sel == "Method" && len(call.Args) >= 3 {
		if m, ok := stringLitValue(call.Args[0]); ok {
			verb = strings.ToUpper(m)
		}
		if p, ok := stringLitValue(call.Args[1]); ok {
			pattern = p
		}
		handlerArg = call.Args[2]
	} else {
		p, ok := stringLitValue(call.Args[0])
		if !ok {
			return false
		}
		if strings.HasPrefix(p, "/") {
			pattern = p
		} else if verb == "HANDLE" {
			if fields := strings.Fields(p); len(fields) == 2 && isValidHTTPMethodToken(fields[0]) && strings.HasPrefix(fields[1], "/") {
				verb = fields[0]
				pattern = fields[1]
			} else {
				return false
			}
		} else {
			return false
		}
		handlerArg = call.Args[len(call.Args)-1]
	}
	if pattern == "" {
		return false
	}

	fullPath := joinRoutePrefix(routePrefix, pattern)
	label := fullPath
	if verb != "" && verb != "HANDLE" {
		label = verb + " " + fullPath
	}

	line := pf.fset.Position(call.Pos()).Line
	entryID := fmt.Sprintf("surface:http:%s:%s:%d", label, pf.relPath, line)
	entryNode := graph.Node{
		ID:            entryID,
		Layer:         graph.LayerSurface,
		Kind:          "http_route",
		TrustBoundary: graph.TrustBoundaryNetworkHTTP,
		Name:          label,
		File:          pf.relPath,
		StartLine:     line,
		EndLine:       line,
	}
	gb.addNode(entryNode)

	// Unwrap middleware wrappers like RequireAuth(adminHandler)
	ownerKey := ownerFuncKey(pf, owner)
	localMW := append([]middlewareRef(nil), mws...)
	targetExpr, inlineMW, truncated := gb.unwrapInlineMiddlewareChain(pf, ownerKey, handlerArg)
	if !truncated {
		localMW = append(localMW, inlineMW...)
	}

	recvVarID := gb.routeReceiverVarID(pf, ownerKey, call, pkgPath, recvType, sel)
	if recvVarID != "" {
		gb.routerTargets[recvVarID] = true
	}

	gb.pendingRoutes = append(gb.pendingRoutes, pendingHTTPRoute{
		entryID:    entryID,
		pf:         pf,
		ownerKey:   ownerKey,
		recvVarID:  recvVarID,
		targetExpr: targetExpr,
		localMW:    localMW,
	})
	return true
}

func (gb *graphBuilder) tryExtractCobraCommand(pf *parsedFile, lit *ast.CompositeLit, mws []middlewareRef) bool {
	typeName := exprTypeName(lit.Type)
	if typeName != "cobra.Command" && typeName != "Command" {
		return false
	}
	var useName string
	var runExpr ast.Expr
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "Use":
			if s, ok := stringLitValue(kv.Value); ok {
				if fields := strings.Fields(s); len(fields) > 0 {
					useName = fields[0]
				}
			}
		case "Run", "RunE":
			runExpr = kv.Value
		}
	}
	if useName == "" {
		return false
	}
	line := pf.fset.Position(lit.Pos()).Line
	gb.emitCLIEntrypoint(pf, useName, line, nil, runExpr, mws)
	return true
}

func (gb *graphBuilder) emitCLIEntrypoint(pf *parsedFile, cmdName string, line int, owner *ast.FuncDecl, runExpr ast.Expr, mws []middlewareRef) {
	entryID := fmt.Sprintf("surface:cli:%s:%s:%d", cmdName, pf.relPath, line)
	gb.addNode(graph.Node{
		ID:            entryID,
		Layer:         graph.LayerSurface,
		Kind:          "cli_cmd",
		TrustBoundary: graph.TrustBoundaryLocalCLI,
		Name:          cmdName,
		File:          pf.relPath,
		StartLine:     line,
		EndLine:       line,
	})
	if runExpr != nil {
		gb.linkEntrypointTarget(entryID, pf, runExpr, mws)
		return
	}
	if owner != nil {
		def := gb.funcsByKey[makeFuncKey(pf.pkgPath, receiverTypeName(owner.Recv), owner.Name.Name)]
		if def != nil {
			gb.linkEntrypointToDef(entryID, def, mws)
		}
	}
}

func (gb *graphBuilder) tryExtractGRPCServer(pf *parsedFile, call *ast.CallExpr, sel string, mws []middlewareRef) bool {
	if !strings.HasPrefix(sel, "Register") || !strings.HasSuffix(sel, "Server") || len(call.Args) < 2 {
		return false
	}
	line := pf.fset.Position(call.Pos()).Line
	entryID := fmt.Sprintf("surface:grpc:%s:%s:%d", sel, pf.relPath, line)
	gb.addNode(graph.Node{
		ID:            entryID,
		Layer:         graph.LayerSurface,
		Kind:          "grpc_service",
		TrustBoundary: graph.TrustBoundaryNetworkGRPC,
		Name:          sel,
		File:          pf.relPath,
		StartLine:     line,
		EndLine:       line,
	})

	implPkg, implType := gb.inferExprType(pf, call.Args[1])
	if implType != "" {
		keys := make([]string, 0, len(gb.funcsByKey))
		for k := range gb.funcsByKey {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			def := gb.funcsByKey[k]
			if def.recvType == implType && def.decl.Name.IsExported() && (implPkg == "" || def.pf.pkgPath == implPkg) {
				gb.linkEntrypointToDef(entryID, def, mws)
			}
		}
	}
	return true
}

func (gb *graphBuilder) tryExtractMCPTool(pf *parsedFile, call *ast.CallExpr, sel string, mws []middlewareRef) bool {
	if sel != "AddTool" && sel != "RegisterTool" && sel != "NewTool" {
		return false
	}
	if len(call.Args) == 0 {
		return false
	}
	toolName := extractMCPToolName(call.Args)
	if toolName == "" {
		toolName = sel
	}
	line := pf.fset.Position(call.Pos()).Line
	entryID := fmt.Sprintf("surface:mcp:%s:%s:%d", toolName, pf.relPath, line)
	gb.addNode(graph.Node{
		ID:            entryID,
		Layer:         graph.LayerSurface,
		Kind:          "mcp_tool",
		TrustBoundary: graph.TrustBoundaryMCPTool,
		Name:          toolName,
		File:          pf.relPath,
		StartLine:     line,
		EndLine:       line,
	})
	if len(call.Args) >= 2 {
		gb.linkEntrypointTarget(entryID, pf, call.Args[len(call.Args)-1], mws)
	}
	return true
}

func extractMCPToolName(args []ast.Expr) string {
	for _, arg := range args {
		expr := arg
		if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
			expr = unary.X
		}
		if lit, ok := expr.(*ast.CompositeLit); ok {
			for _, elt := range lit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "Name" {
					continue
				}
				if s, ok := stringLitValue(kv.Value); ok && strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	}
	for _, arg := range args {
		if s, ok := stringLitValue(arg); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	if len(args) > 0 {
		return exprName(args[0])
	}
	return ""
}

func (gb *graphBuilder) linkEntrypointTarget(entryID string, pf *parsedFile, targetExpr ast.Expr, mws []middlewareRef) {
	if targetExpr == nil {
		return
	}
	if fl, ok := targetExpr.(*ast.FuncLit); ok {
		line := pf.fset.Position(fl.Pos()).Line
		end := pf.fset.Position(fl.End()).Line
		domID := fmt.Sprintf("domain:inline:%s:%d", pf.relPath, line)
		controls := gb.collectInlineControls(pf, fl.Body)
		gb.addNode(graph.Node{
			ID:        domID,
			Layer:     graph.LayerDomain,
			Kind:      "handler",
			Name:      fmt.Sprintf("inline@%s:%d", filepath.Base(pf.relPath), line),
			File:      pf.relPath,
			StartLine: line,
			EndLine:   end,
			Controls:  controls,
		})
		accControls := gb.connectChain(entryID, domID, mws, controls)
		gb.traceBlock(pf, "", fl.Body, domID, accControls, map[string]bool{}, 0)
		return
	}

	if def := gb.resolveExprToFuncDef(pf, targetExpr); def != nil {
		gb.linkEntrypointToDef(entryID, def, mws)
	}
}

func (gb *graphBuilder) linkEntrypointToDef(entryID string, def *funcDef, mws []middlewareRef) {
	domID := "domain:" + def.key
	controls := append(filterDomainControls(classifyControl(def.name, gb.cfg)), gb.collectInlineControls(def.pf, def.decl.Body)...)
	gb.addNode(graph.Node{
		ID:        domID,
		Layer:     graph.LayerDomain,
		Kind:      "func",
		Name:      def.key,
		File:      def.pf.relPath,
		StartLine: def.startLine,
		EndLine:   def.endLine,
		Controls:  controls,
	})
	accControls := gb.connectChain(entryID, domID, mws, controls)
	visited := map[string]bool{traceVisitKey(def.key, len(accControls) == 0): true}
	gb.traceBlock(def.pf, def.key, def.decl.Body, domID, accControls, visited, 0)
}
