package golang

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"
)

func (gb *graphBuilder) isTLSConfigComposite(pf *parsedFile, lit *ast.CompositeLit) bool {
	if lit == nil {
		return false
	}
	if pf.types != nil {
		if tv, ok := pf.types.Types[lit]; ok && isValidGoType(tv.Type) {
			t := types.Unalias(tv.Type)
			for {
				ptr, ok := t.(*types.Pointer)
				if !ok {
					break
				}
				t = types.Unalias(ptr.Elem())
			}
			if named, ok := t.(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
				return named.Obj().Pkg().Path() == "crypto/tls" && named.Obj().Name() == "Config"
			}
		}
	}
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Config" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if pkgPath, exists := pf.imports[id.Name]; exists {
		return pkgPath == "crypto/tls"
	}
	return id.Name == "tls"
}

func unwrapTLSExpr(expr ast.Expr) ast.Expr {
	for expr != nil {
		switch x := expr.(type) {
		case *ast.ParenExpr:
			expr = x.X
		case *ast.CallExpr:
			if len(x.Args) == 1 {
				if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "uint16" || id.Name == "uint" || id.Name == "int") {
					expr = x.Args[0]
					continue
				}
			}
			return expr
		default:
			return expr
		}
	}
	return nil
}

func classifyTLSVersionExpr(expr ast.Expr) (strict, weak, isZero bool) {
	e := unwrapTLSExpr(expr)
	if e == nil {
		return false, false, false
	}
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.INT {
		v, err := strconv.ParseUint(lit.Value, 0, 16)
		if err != nil {
			return false, false, false
		}
		switch v {
		case 0:
			return false, false, true
		case 0x0303, 0x0304:
			return true, false, false
		case 0x0300, 0x0301, 0x0302:
			return false, true, false
		default:
			return false, false, false
		}
	}
	val := exprName(e)
	switch {
	case val == "VersionTLS12" || strings.HasSuffix(val, ".VersionTLS12") ||
		val == "VersionTLS13" || strings.HasSuffix(val, ".VersionTLS13"):
		return true, false, false
	case val == "VersionSSL30" || strings.HasSuffix(val, ".VersionSSL30") ||
		val == "VersionTLS10" || strings.HasSuffix(val, ".VersionTLS10") ||
		val == "VersionTLS11" || strings.HasSuffix(val, ".VersionTLS11"):
		return false, true, false
	default:
		return false, false, false
	}
}

func classifyBoolLiteralExpr(expr ast.Expr) (isTrue, isFalse, isDynamic bool) {
	e := unwrapTLSExpr(expr)
	if id, ok := e.(*ast.Ident); ok {
		switch id.Name {
		case "true":
			return true, false, false
		case "false":
			return false, true, false
		}
	}
	return false, false, true
}

func containsCompositeLit(expr ast.Expr, target *ast.CompositeLit) bool {
	if expr == target {
		return true
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		return u.X == target
	}
	return false
}

func findAssignedIdentForComposite(body *ast.BlockStmt, target *ast.CompositeLit) string {
	if body == nil || target == nil {
		return ""
	}
	var bound string
	ast.Inspect(body, func(n ast.Node) bool {
		if bound != "" {
			return false
		}
		switch s := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range s.Rhs {
				if containsCompositeLit(rhs, target) && i < len(s.Lhs) {
					if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
						bound = id.Name
						return false
					}
				}
			}
		case *ast.ValueSpec:
			for i, val := range s.Values {
				if containsCompositeLit(val, target) && i < len(s.Names) {
					if s.Names[i].Name != "_" {
						bound = s.Names[i].Name
						return false
					}
				}
			}
		}
		return true
	})
	return bound
}

func exprUsesAnyIdent(expr ast.Expr, names map[string]bool) bool {
	e := unwrapTLSExpr(expr)
	switch x := e.(type) {
	case *ast.Ident:
		return names[x.Name]
	case *ast.StarExpr:
		return exprUsesAnyIdent(x.X, names)
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return exprUsesAnyIdent(x.X, names)
		}
	}
	return false
}

type tlsConfigFlags struct {
	hasStrictMin    bool
	hasWeakOrDyn    bool
	insecureTrue    bool
	insecureDynamic bool
}

func (gb *graphBuilder) inspectTLSConfigLiteral(pf *parsedFile, body *ast.BlockStmt, lit *ast.CompositeLit) (badges []string, insecure bool, isTLS bool) {
	if !gb.isTLSConfigComposite(pf, lit) {
		return nil, false, false
	}

	var flags tlsConfigFlags
	inspectTLSCompositeFields(lit, &flags)

	if body != nil {
		if boundVar := findAssignedIdentForComposite(body, lit); boundVar != "" {
			gb.inspectTLSPostMutations(pf, body, lit.Pos(), boundVar, &flags)
		}
	}

	if flags.insecureTrue {
		return nil, true, true
	}
	if flags.insecureDynamic || flags.hasWeakOrDyn {
		return nil, false, true
	}
	if flags.hasStrictMin {
		return []string{"tls_strict"}, false, true
	}
	return nil, false, true
}

func inspectTLSCompositeFields(lit *ast.CompositeLit, flags *tlsConfigFlags) {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch k.Name {
		case "InsecureSkipVerify":
			t, _, dyn := classifyBoolLiteralExpr(kv.Value)
			if t {
				flags.insecureTrue = true
			} else if dyn {
				flags.insecureDynamic = true
			}
		case "MinVersion":
			strict, weak, isZero := classifyTLSVersionExpr(kv.Value)
			if strict {
				flags.hasStrictMin = true
			} else if weak || isZero || !strict {
				flags.hasWeakOrDyn = true
				flags.hasStrictMin = false
			}
		case "MaxVersion":
			strict, weak, isZero := classifyTLSVersionExpr(kv.Value)
			if weak || (!strict && !isZero) {
				flags.hasWeakOrDyn = true
			}
		}
	}
}

func (gb *graphBuilder) inspectTLSPostMutations(pf *parsedFile, body *ast.BlockStmt, litPos token.Pos, boundVar string, flags *tlsConfigFlags) {
	topLevelStmts := make(map[ast.Node]bool, len(body.List))
	for _, st := range body.List {
		topLevelStmts[st] = true
	}
	aliases := map[string]bool{boundVar: true}
	passedToExternalHelper := false

	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if n.Pos() <= litPos {
			return true
		}
		switch s := n.(type) {
		case *ast.ValueSpec:
			for i, val := range s.Values {
				if exprUsesAnyIdent(val, aliases) && i < len(s.Names) && s.Names[i].Name != "_" {
					aliases[s.Names[i].Name] = true
				}
			}
		case *ast.CallExpr:
			pkgPath, _, _ := gb.resolveCallSignature(pf, s)
			if pkgPath != "crypto/tls" {
				for _, arg := range s.Args {
					if exprUsesAnyIdent(arg, aliases) {
						passedToExternalHelper = true
					}
				}
			}
		case *ast.AssignStmt:
			inspectTLSAssignMutation(s, aliases, topLevelStmts, flags)
		}
		return true
	})
	if passedToExternalHelper {
		flags.hasStrictMin = false
	}
}

func inspectTLSAssignMutation(s *ast.AssignStmt, aliases map[string]bool, topLevelStmts map[ast.Node]bool, flags *tlsConfigFlags) {
	for i, rhs := range s.Rhs {
		if exprUsesAnyIdent(rhs, aliases) && i < len(s.Lhs) {
			if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
				aliases[id.Name] = true
			}
		}
	}
	for i, lhs := range s.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			continue
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			if sel.Sel.Name == "InsecureSkipVerify" && i < len(s.Rhs) {
				t, _, dyn := classifyBoolLiteralExpr(s.Rhs[i])
				if t || dyn {
					flags.hasWeakOrDyn = true
					flags.hasStrictMin = false
				}
			}
			continue
		}
		if !aliases[id.Name] || i >= len(s.Rhs) {
			continue
		}
		rhs := s.Rhs[i]
		switch sel.Sel.Name {
		case "InsecureSkipVerify":
			t, _, dyn := classifyBoolLiteralExpr(rhs)
			if t {
				flags.insecureTrue = true
			} else if dyn {
				flags.insecureDynamic = true
			}
		case "MinVersion":
			strict, weak, isZero := classifyTLSVersionExpr(rhs)
			if weak || isZero || !strict {
				flags.hasWeakOrDyn = true
				flags.hasStrictMin = false
			} else if topLevelStmts[s] && !flags.hasWeakOrDyn {
				flags.hasStrictMin = true
			}
		case "MaxVersion":
			strict, weak, isZero := classifyTLSVersionExpr(rhs)
			if weak || (!strict && !isZero) {
				flags.hasWeakOrDyn = true
			}
		}
	}
}
