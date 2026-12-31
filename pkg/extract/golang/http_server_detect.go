package golang

import (
	"fmt"
	"go/ast"
	"go/types"
	"strings"
)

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
