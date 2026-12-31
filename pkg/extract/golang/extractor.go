package golang

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

const maxCallDepth = 16

// Extractor extracts Go 4-layer architecture and security graphs using go/ast and go/packages.
type Extractor struct{}

// New returns a Go LayerExtractor.
func New() *Extractor {
	return &Extractor{}
}

// Name returns the canonical extractor name.
func (e *Extractor) Name() string { return "golang" }

// Languages returns supported languages.
func (e *Extractor) Languages() []string { return []string{"go"} }

// Detect reports whether the confined repository root contains Go sources or go.mod.
func (e *Extractor) Detect(ctx context.Context, root *os.Root) (bool, error) {
	if root == nil {
		return false, fmt.Errorf("repository root is nil")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if info, err := root.Lstat("go.mod"); err == nil && info.Mode().IsRegular() {
		return true, nil
	}

	var found bool
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if shouldSkipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") {
			info, err := root.Lstat(p)
			if err == nil && info.Mode()&fs.ModeSymlink == 0 && info.Mode().IsRegular() {
				found = true
				return fs.SkipAll
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return found, nil
}

// Extract analyzes Go packages and ASTs inside root without executing repository code.
func (e *Extractor) Extract(ctx context.Context, root *os.Root, req extract.Request) (*extract.Result, error) {
	if root == nil {
		return nil, fmt.Errorf("repository root is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cfg, err := loadConfig(root, req.ConfigPath)
	if err != nil {
		return nil, err
	}

	allowedFiles, warnings, err := collectGoFiles(ctx, root, req, cfg)
	if err != nil {
		return nil, err
	}
	if len(allowedFiles) == 0 {
		warnings = append(warnings, "no_go_packages: no Go source files found in repository")
		return &extract.Result{Warnings: warnings}, nil
	}

	loaded, loadWarnings, err := loadGoPackages(ctx, root, req, allowedFiles)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, loadWarnings...)
	if len(loaded) == 0 {
		warnings = append(warnings, "no_go_packages: no Go packages loaded")
	}

	builder := newGraphBuilder(cfg, loaded, warnings)
	builder.run(ctx)

	return builder.result(), nil
}

func shouldSkipDir(name string) bool {
	switch name {
	case ".git", "vendor", "dist", "node_modules":
		return true
	default:
		return false
	}
}

func isIgnoredPath(rel string, ignores []string) bool {
	for _, prefix := range ignores {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}

func collectGoFiles(ctx context.Context, root *os.Root, req extract.Request, cfg Config) (map[string]bool, []string, error) {
	allowed := make(map[string]bool)
	var warnings []string

	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			warnings = append(warnings, fmt.Sprintf("walk %s: %v", p, walkErr))
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := filepath.ToSlash(filepath.Clean(p))
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if shouldSkipDir(d.Name()) || isIgnoredPath(rel, cfg.Ignore) {
				return filepath.SkipDir
			}
			info, err := root.Lstat(rel)
			if err == nil && info.Mode()&fs.ModeSymlink != 0 {
				warnings = append(warnings, fmt.Sprintf("skipped symlink directory %s", rel))
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			if d.Name() == "go.mod" || d.Name() == "go.sum" {
				info, err := root.Lstat(rel)
				if err == nil && (info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular()) {
					return fmt.Errorf("refused non-regular or symlink %s", rel)
				}
			}
			return nil
		}
		if isIgnoredPath(rel, cfg.Ignore) {
			return nil
		}
		if !req.IncludeTests && strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		info, err := root.Lstat(rel)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("stat %s: %v", rel, err))
			return nil
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			warnings = append(warnings, fmt.Sprintf("skipped symlink %s", rel))
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > req.MaxFileBytes {
			warnings = append(warnings, fmt.Sprintf("skipped oversized file %s (%d bytes > %d)", rel, info.Size(), req.MaxFileBytes))
			return nil
		}

		if req.MaxFiles > 0 && len(allowed) >= req.MaxFiles {
			return fmt.Errorf("%w (%d)", extract.ErrMaxFilesExceeded, req.MaxFiles)
		}

		allowed[rel] = true
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return allowed, warnings, nil
}

type funcDef struct {
	key       string
	shortKey  string
	recvType  string
	name      string
	pf        *parsedFile
	decl      *ast.FuncDecl
	startLine int
	endLine   int
}

type graphBuilder struct {
	cfg      Config
	files    []*parsedFile
	warnings []string

	funcsByKey   map[string]*funcDef
	funcsByShort map[string][]*funcDef

	nodesMap map[string]graph.Node
	edgesMap map[string]graph.Edge

	pendingRoutes         []pendingHTTPRoute
	outerHandlers         []outerHandlerSite
	pendingEmptyServers   []pendingEmptyServer
	assignmentsByTarget   map[string][]assignmentSite
	returnsByFunc         map[string][]returnSite
	passedRouterArgs      map[string][]string
	paramPassedFrom       map[string][]boundParamExpr
	muxChildLinks         map[string][]muxChildLink
	routerTargets         map[string]bool
	httpServerVars        map[string]bool
	serverHandlerAssigned map[string]bool
	serverHasHandlerLit   map[string]bool
	seenServerLits        map[*ast.CompositeLit]bool
	pkgLevelVars          map[string]map[string]bool
}

func newGraphBuilder(cfg Config, files []*parsedFile, warnings []string) *graphBuilder {
	gb := &graphBuilder{
		cfg:                   cfg,
		files:                 files,
		warnings:              warnings,
		funcsByKey:            make(map[string]*funcDef),
		funcsByShort:          make(map[string][]*funcDef),
		nodesMap:              make(map[string]graph.Node),
		edgesMap:              make(map[string]graph.Edge),
		assignmentsByTarget:   make(map[string][]assignmentSite),
		returnsByFunc:         make(map[string][]returnSite),
		passedRouterArgs:      make(map[string][]string),
		paramPassedFrom:       make(map[string][]boundParamExpr),
		muxChildLinks:         make(map[string][]muxChildLink),
		routerTargets:         make(map[string]bool),
		httpServerVars:        make(map[string]bool),
		serverHandlerAssigned: make(map[string]bool),
		serverHasHandlerLit:   make(map[string]bool),
		seenServerLits:        make(map[*ast.CompositeLit]bool),
		pkgLevelVars:          make(map[string]map[string]bool),
	}
	gb.indexFunctions()
	return gb
}

func (gb *graphBuilder) indexFunctions() {
	for _, pf := range gb.files {
		if pf.astVarTypes == nil {
			pf.astVarTypes = make(map[string]string)
		}
		for _, decl := range pf.file.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				indexASTVarDecls(pf, "", gd)
				continue
			}
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil {
				continue
			}
			recv := receiverTypeName(fd.Recv)
			key := makeFuncKey(pf.pkgPath, recv, fd.Name.Name)
			short := makeFuncKey("", recv, fd.Name.Name)
			start := pf.fset.Position(fd.Pos()).Line
			end := pf.fset.Position(fd.End()).Line

			indexASTFuncVarTypes(pf, key, fd)

			def := &funcDef{
				key:       key,
				shortKey:  short,
				recvType:  recv,
				name:      fd.Name.Name,
				pf:        pf,
				decl:      fd,
				startLine: start,
				endLine:   end,
			}
			gb.funcsByKey[key] = def
			gb.funcsByShort[short] = append(gb.funcsByShort[short], def)
			if recv == "" {
				gb.funcsByShort[fd.Name.Name] = append(gb.funcsByShort[fd.Name.Name], def)
			}
		}
	}
}

func indexASTVarDecls(pf *parsedFile, scopeKey string, gd *ast.GenDecl) {
	if pf == nil || gd == nil {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		typeHint := resolveASTTypeExpr(pf, vs.Type)
		for i, name := range vs.Names {
			if name == nil || name.Name == "_" {
				continue
			}
			hint := typeHint
			if hint == "" && i < len(vs.Values) {
				hint = resolveASTValueExprType(pf, vs.Values[i])
			}
			if hint != "" {
				pf.astVarTypes[scopeKey+"|"+name.Name] = hint
			}
		}
	}
}

func indexASTFuncVarTypes(pf *parsedFile, scopeKey string, fd *ast.FuncDecl) {
	if pf == nil || fd == nil {
		return
	}
	recordFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			hint := resolveASTTypeExpr(pf, field.Type)
			if hint == "" {
				continue
			}
			for _, name := range field.Names {
				if name != nil && name.Name != "_" {
					pf.astVarTypes[scopeKey+"|"+name.Name] = hint
				}
			}
		}
	}
	recordFieldList(fd.Recv)
	if fd.Type != nil {
		recordFieldList(fd.Type.Params)
	}
	if fd.Body == nil {
		return
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				indexASTVarDecls(pf, scopeKey, gd)
			}
		case *ast.AssignStmt:
			if len(s.Lhs) > 0 && len(s.Rhs) == 1 {
				// Handle two-value assignment: root, err := os.OpenRoot(...)
				if hint := resolveASTValueExprType(pf, s.Rhs[0]); hint != "" {
					if id, ok := s.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						pf.astVarTypes[scopeKey+"|"+id.Name] = hint
					}
				}
				return true
			}
			for i, lhs := range s.Lhs {
				if i >= len(s.Rhs) {
					continue
				}
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				if hint := resolveASTValueExprType(pf, s.Rhs[i]); hint != "" {
					pf.astVarTypes[scopeKey+"|"+id.Name] = hint
				}
			}
		}
		return true
	})
}

func resolveASTTypeExpr(pf *parsedFile, expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch t := expr.(type) {
	case *ast.StarExpr:
		if inner := resolveASTTypeExpr(pf, t.X); inner != "" {
			return "*" + inner
		}
	case *ast.Ident:
		if pf != nil && pf.pkgPath != "" {
			return pf.pkgPath + "." + t.Name
		}
		return t.Name
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok && t.Sel != nil {
			if pf != nil {
				if imp, ok := pf.imports[id.Name]; ok {
					return imp + "." + t.Sel.Name
				}
			}
			return id.Name + "." + t.Sel.Name
		}
	}
	return ""
}

func resolveASTValueExprType(pf *parsedFile, expr ast.Expr) string {
	expr = unwrapParens(expr)
	switch v := expr.(type) {
	case *ast.UnaryExpr:
		if v.Op == token.AND {
			if inner := resolveASTValueExprType(pf, v.X); inner != "" && !strings.HasPrefix(inner, "*") {
				return "*" + inner
			}
		}
	case *ast.CompositeLit:
		return resolveASTTypeExpr(pf, v.Type)
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil {
			if id, ok := sel.X.(*ast.Ident); ok && pf != nil {
				imp := pf.imports[id.Name]
				switch {
				case imp == "os" && sel.Sel.Name == "OpenRoot":
					return "*os.Root"
				case imp == "net/http" && sel.Sel.Name == "NewServeMux":
					return "*net/http.ServeMux"
				case imp == "database/sql" && sel.Sel.Name == "Open":
					return "*database/sql.DB"
				}
			}
		}
	}
	return ""
}

func receiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return exprTypeName(recv.List[0].Type)
}

func exprTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return exprTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return exprTypeName(t.X) + "." + t.Sel.Name
	case *ast.IndexExpr:
		return exprTypeName(t.X)
	case *ast.IndexListExpr:
		return exprTypeName(t.X)
	default:
		return ""
	}
}

func makeFuncKey(pkgPath, recv, name string) string {
	var b strings.Builder
	if pkgPath != "" {
		b.WriteString(pkgPath)
		b.WriteByte('.')
	}
	if recv != "" {
		b.WriteByte('(')
		b.WriteString(recv)
		b.WriteString(").")
	}
	b.WriteString(name)
	return b.String()
}

func (gb *graphBuilder) addNode(n graph.Node) {
	if n.ID == "" {
		return
	}
	if existing, ok := gb.nodesMap[n.ID]; ok {
		existing.Controls = append(existing.Controls, n.Controls...)
		existing.ReverseReachableFrom = append(existing.ReverseReachableFrom, n.ReverseReachableFrom...)
		if len(n.Metadata) > 0 {
			if existing.Metadata == nil {
				existing.Metadata = make(map[string]string, len(n.Metadata))
			}
			for k, v := range n.Metadata {
				existing.Metadata[k] = v
			}
		}
		gb.nodesMap[n.ID] = existing
		return
	}
	gb.nodesMap[n.ID] = n
}

func (gb *graphBuilder) addEdge(e graph.Edge) {
	if e.From == "" || e.To == "" || e.From == e.To {
		return
	}
	key := fmt.Sprintf("%s|%s|%s", e.From, e.To, e.Kind)
	if existing, ok := gb.edgesMap[key]; ok {
		existing.Controls = append(existing.Controls, e.Controls...)
		if e.UnguardedRisk {
			existing.UnguardedRisk = true
		}
		gb.edgesMap[key] = existing
		return
	}
	gb.edgesMap[key] = e
}

func (gb *graphBuilder) run(ctx context.Context) {
	gb.indexProgramBindings()
	for _, pf := range gb.files {
		if ctx.Err() != nil {
			return
		}
		for _, decl := range pf.file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			gb.scanEntrypointsInBlock(pf, fd, fd.Body, "", nil)
		}
	}
	gb.propagateOuterHTTPMiddleware()
	gb.extractJSONRPCMCPTools()
	gb.extractCLISwitchCommands()
}
