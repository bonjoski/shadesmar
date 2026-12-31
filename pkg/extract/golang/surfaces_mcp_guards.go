package golang

import (
	"fmt"
	"go/ast"
	"go/token"
	"slices"
	"strings"
)

func (gb *graphBuilder) collectAllMapEntries() map[string][]mapEntrySite {
	out := make(map[string][]mapEntrySite)
	for _, pf := range gb.files {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				gb.inspectMapEntryNode(pf, "", d, out)
			case *ast.FuncDecl:
				if d.Body == nil || d.Name == nil {
					continue
				}
				ownerKey := makeFuncKey(pf.pkgPath, receiverTypeName(d.Recv), d.Name.Name)
				gb.inspectMapEntryNode(pf, ownerKey, d.Body, out)
			}
		}
	}
	return out
}

func (gb *graphBuilder) inspectMapEntryNode(pf *parsedFile, ownerKey string, node ast.Node, out map[string][]mapEntrySite) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			gb.recordMapCompositeFields(pf, ownerKey, x, out)
		case *ast.AssignStmt:
			gb.recordMapAssignStmt(pf, ownerKey, x, out)
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if name == nil || name.Name == "_" || i >= len(x.Values) {
					continue
				}
				if targetID := gb.exprTargetVarID(pf, ownerKey, name); targetID != "" {
					recordMapLiteralEntries(pf, targetID, x.Values[i], out)
				}
			}
		}
		return true
	})
}

func (gb *graphBuilder) recordMapCompositeFields(pf *parsedFile, ownerKey string, lit *ast.CompositeLit, out map[string][]mapEntrySite) {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if fieldID := gb.exprTargetVarID(pf, ownerKey, kv.Key); fieldID != "" {
			recordMapLiteralEntries(pf, fieldID, kv.Value, out)
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name != "" {
			recordMapLiteralEntries(pf, fmt.Sprintf("fieldfallback:%s:%s", pf.pkgPath, id.Name), kv.Value, out)
		}
	}
}

func (gb *graphBuilder) recordMapAssignStmt(pf *parsedFile, ownerKey string, x *ast.AssignStmt, out map[string][]mapEntrySite) {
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
			recordMapLiteralEntries(pf, targetID, x.Rhs[i], out)
		}
	}
}

func recordMapLiteralEntries(pf *parsedFile, targetID string, rhs ast.Expr, out map[string][]mapEntrySite) {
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
