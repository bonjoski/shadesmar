package golang

import (
	"context"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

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

type parsedFile struct {
	relPath     string
	pkgPath     string
	pkgName     string
	fset        *token.FileSet
	file        *ast.File
	types       *types.Info
	imports     map[string]string
	astVarTypes map[string]string
}

func buildSafeEnv() []string {
	env := make([]string, 0, len(os.Environ())+4)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOPACKAGESDRIVER=") || strings.HasPrefix(kv, "CGO_ENABLED=") || strings.HasPrefix(kv, "GOWORK=") || strings.HasPrefix(kv, "GOTOOLCHAIN=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOPACKAGESDRIVER=off", "CGO_ENABLED=0", "GOWORK=off", "GOTOOLCHAIN=local")
}

func isWithinRoot(filename, rootDir, evalRoot string) bool {
	if filename == "" {
		return false
	}
	for _, base := range []string{rootDir, evalRoot} {
		rel, err := filepath.Rel(base, filename)
		if err == nil {
			clean := filepath.ToSlash(filepath.Clean(rel))
			if clean != ".." && !strings.HasPrefix(clean, "../") {
				return true
			}
		}
	}
	return false
}

func loadGoPackages(ctx context.Context, root *os.Root, req extract.Request, allowedFiles map[string]bool) ([]*parsedFile, []string, error) {
	rootDir := root.Name()
	evalRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		evalRoot = rootDir
	}

	cfg := &packages.Config{
		Context: ctx,
		Mode: packages.NeedName |
			packages.NeedFiles |
			packages.NeedCompiledGoFiles |
			packages.NeedImports |
			packages.NeedSyntax |
			packages.NeedTypes |
			packages.NeedTypesInfo,
		Dir:   rootDir,
		Tests: req.IncludeTests,
		Env:   buildSafeEnv(),
		ParseFile: func(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
			if isWithinRoot(filename, rootDir, evalRoot) {
				rel, ok := toAllowedRelPath(filename, rootDir, evalRoot, allowedFiles)
				if !ok {
					return nil, scanner.ErrorList{{
						Pos: token.Position{Filename: filename, Line: 1, Column: 1},
						Msg: fmt.Sprintf("file %q excluded by repository confinement", filename),
					}}
				}
				f, err := root.Open(rel)
				if err != nil {
					return nil, err
				}
				defer f.Close()
				bounded, err := io.ReadAll(io.LimitReader(f, req.MaxFileBytes+1))
				if err != nil {
					return nil, err
				}
				if int64(len(bounded)) > req.MaxFileBytes {
					return nil, scanner.ErrorList{{
						Pos: token.Position{Filename: rel, Line: 1, Column: 1},
						Msg: fmt.Sprintf("file %q exceeds MaxFileBytes (%d)", rel, req.MaxFileBytes),
					}}
				}
				return parser.ParseFile(fset, filename, bounded, parser.ParseComments)
			}
			// External toolchain/module cache file needed for type info.
			if info, err := os.Lstat(filename); err == nil && info.Mode()&fs.ModeSymlink != 0 {
				return nil, scanner.ErrorList{{
					Pos: token.Position{Filename: filename, Line: 1, Column: 1},
					Msg: fmt.Sprintf("external symlink %q refused", filename),
				}}
			}
			return parser.ParseFile(fset, filename, src, parser.ParseComments)
		},
	}

	pkgs, loadErr := packages.Load(cfg, "./...")
	var warnings []string
	if loadErr != nil {
		warnings = append(warnings, fmt.Sprintf("go/packages fallback (%v)", loadErr))
	}

	modulePath := readGoModulePath(root)
	dirToPkgPath := make(map[string]string)
	cgoDegradedPkgs := make(map[string]bool)

	recordPkgDir := func(files []string, pkgPath string) {
		if pkgPath == "" {
			return
		}
		for _, f := range files {
			if rel, ok := toAllowedRelPath(f, rootDir, evalRoot, allowedFiles); ok {
				dirToPkgPath[filepath.ToSlash(filepath.Dir(rel))] = pkgPath
			}
		}
	}

	byRel := make(map[string]*parsedFile)
	for _, pkg := range pkgs {
		recordPkgDir(pkg.GoFiles, pkg.PkgPath)
		recordPkgDir(pkg.CompiledGoFiles, pkg.PkgPath)
		recordPkgDir(pkg.IgnoredFiles, pkg.PkgPath)

		var pkgHasCGoErr bool
		for _, pkgErr := range pkg.Errors {
			if isCGoImportOrSymbolError(pkgErr.Msg) {
				pkgHasCGoErr = true
			} else if !isBuildConstraintExcludeError(pkgErr.Msg) {
				warnings = append(warnings, fmt.Sprintf("%s: %s", pkg.PkgPath, pkgErr.Msg))
			}
		}
		if pkgHasCGoErr && pkg.PkgPath != "" {
			cgoDegradedPkgs[pkg.PkgPath] = true
		}

		for i, astFile := range pkg.Syntax {
			if astFile == nil || pkg.Fset == nil {
				continue
			}
			var absPath string
			if i < len(pkg.CompiledGoFiles) {
				absPath = pkg.CompiledGoFiles[i]
			} else {
				absPath = pkg.Fset.Position(astFile.Pos()).Filename
			}
			rel, ok := toAllowedRelPath(absPath, rootDir, evalRoot, allowedFiles)
			if !ok {
				continue
			}
			if _, exists := byRel[rel]; exists {
				continue
			}
			pkgName := pkg.Name
			if pkgName == "" && astFile.Name != nil {
				pkgName = astFile.Name.Name
			}
			if hasCGoMarkers(astFile) && pkg.PkgPath != "" {
				cgoDegradedPkgs[pkg.PkgPath] = true
			}
			byRel[rel] = &parsedFile{
				relPath: rel,
				pkgPath: pkg.PkgPath,
				pkgName: pkgName,
				fset:    pkg.Fset,
				file:    astFile,
				types:   pkg.TypesInfo,
				imports: collectImports(astFile),
			}
		}
	}

	// Parse any remaining allowed files via os.Root fallback (e.g., CGo files under CGO_ENABLED=0 or repos without go.mod).
	sortedAllowed := make([]string, 0, len(allowedFiles))
	for rel := range allowedFiles {
		sortedAllowed = append(sortedAllowed, rel)
	}
	slices.Sort(sortedAllowed)

	for _, rel := range sortedAllowed {
		if _, exists := byRel[rel]; exists {
			continue
		}
		pf, err := parseFileFromRoot(root, rel, req.MaxFileBytes)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("parse %s: %v", rel, err))
			continue
		}
		pf.pkgPath = inferFallbackPkgPath(rel, pf.pkgName, modulePath, dirToPkgPath)
		if hasCGoMarkers(pf.file) {
			cgoDegradedPkgs[pf.pkgPath] = true
		}
		byRel[rel] = pf
	}

	if len(cgoDegradedPkgs) > 0 {
		sortedPkgs := make([]string, 0, len(cgoDegradedPkgs))
		for p := range cgoDegradedPkgs {
			if p != "" {
				sortedPkgs = append(sortedPkgs, p)
			}
		}
		slices.Sort(sortedPkgs)
		for _, p := range sortedPkgs {
			warnings = append(warnings, fmt.Sprintf("cgo_degraded:%s: retained AST extraction under CGO_ENABLED=0 and GOPACKAGESDRIVER=off", p))
		}
	}

	out := make([]*parsedFile, 0, len(byRel))
	for _, rel := range sortedAllowed {
		if pf, ok := byRel[rel]; ok {
			out = append(out, pf)
		}
	}
	return out, warnings, nil
}

func readGoModulePath(root *os.Root) string {
	info, err := root.Lstat("go.mod")
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ""
	}
	f, err := root.Open("go.mod")
	if err != nil {
		return ""
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, graph.MaxConfigBytes+1))
	if err != nil || int64(len(raw)) > graph.MaxConfigBytes {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			mod := strings.Trim(fields[1], "\"`")
			return strings.TrimSpace(mod)
		}
	}
	return ""
}

func inferFallbackPkgPath(rel, pkgName, modulePath string, dirToPkgPath map[string]string) string {
	relDir := filepath.ToSlash(filepath.Dir(rel))
	if p, ok := dirToPkgPath[relDir]; ok && p != "" {
		return p
	}
	if modulePath != "" {
		if relDir == "." || relDir == "" {
			return modulePath
		}
		return modulePath + "/" + relDir
	}
	return pkgName
}

func isCGoImportOrSymbolError(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "could not import c") ||
		strings.Contains(lower, "no metadata for c") ||
		strings.Contains(lower, "cgo files not allowed") ||
		strings.Contains(lower, "undefined: c")
}

func isBuildConstraintExcludeError(msg string) bool {
	return strings.Contains(strings.ToLower(msg), "build constraints exclude all go files")
}

func hasCGoMarkers(f *ast.File) bool {
	if f == nil {
		return false
	}
	for _, imp := range f.Imports {
		if imp.Path == nil {
			continue
		}
		if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == "C" {
			return true
		}
	}
	for _, cg := range f.Comments {
		if cg.Pos() > f.Package {
			break
		}
		for _, c := range cg.List {
			if expr, err := constraint.Parse(c.Text); err == nil {
				if constraintRequiresCGo(expr) {
					return true
				}
			}
		}
	}
	return false
}

func constraintRequiresCGo(expr constraint.Expr) bool {
	switch e := expr.(type) {
	case *constraint.TagExpr:
		return e.Tag == "cgo"
	case *constraint.NotExpr:
		return constraintForbidsNoCGo(e.X)
	case *constraint.AndExpr:
		return constraintRequiresCGo(e.X) || constraintRequiresCGo(e.Y)
	case *constraint.OrExpr:
		return constraintRequiresCGo(e.X) && constraintRequiresCGo(e.Y)
	default:
		return false
	}
}

func constraintForbidsNoCGo(expr constraint.Expr) bool {
	switch e := expr.(type) {
	case *constraint.NotExpr:
		return constraintRequiresCGo(e.X)
	case *constraint.AndExpr:
		return constraintForbidsNoCGo(e.X) && constraintForbidsNoCGo(e.Y)
	case *constraint.OrExpr:
		return constraintForbidsNoCGo(e.X) || constraintForbidsNoCGo(e.Y)
	default:
		return false
	}
}

func toAllowedRelPath(absPath, rootDir, evalRoot string, allowed map[string]bool) (string, bool) {
	if absPath == "" {
		return "", false
	}
	for _, base := range []string{rootDir, evalRoot} {
		rel, err := filepath.Rel(base, absPath)
		if err == nil {
			clean := filepath.ToSlash(filepath.Clean(rel))
			if !strings.HasPrefix(clean, "..") && allowed[clean] {
				return clean, true
			}
		}
	}
	return "", false
}

func parseFileFromRoot(root *os.Root, rel string, maxBytes int64) (*parsedFile, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("exceeds MaxFileBytes (%d)", maxBytes)
	}

	fset := token.NewFileSet()
	astFile, err := parser.ParseFile(fset, rel, raw, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	pkgName := ""
	if astFile.Name != nil {
		pkgName = astFile.Name.Name
	}
	return &parsedFile{
		relPath: rel,
		pkgPath: pkgName,
		pkgName: pkgName,
		fset:    fset,
		file:    astFile,
		imports: collectImports(astFile),
	}, nil
}

func collectImports(f *ast.File) map[string]string {
	out := make(map[string]string)
	for _, imp := range f.Imports {
		if imp.Path == nil {
			continue
		}
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var alias string
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(importPath, "/")
			alias = parts[len(parts)-1]
		}
		if alias != "" && alias != "_" && alias != "." {
			out[alias] = importPath
		}
	}
	return out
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
			pkgPath, recvType, sel := gb.resolveCallSignature(pf, x)
			recvKey := callReceiverKey(x)
			// 1. Router middleware registration: r.Use(mw...)
			if sel == "Use" && len(x.Args) > 0 && recvKey != "" {
				for _, arg := range x.Args {
					mwName := exprName(arg)
					if mwName == "" {
						continue
					}
					line := pf.fset.Position(arg.Pos()).Line
					controls := classifyControl(mwName, gb.cfg)
					mwID := gb.qualifyMiddlewareExprID(pf, arg, mwName)
					mwByRecv[recvKey] = append(mwByRecv[recvKey], middlewareRef{
						id:       mwID,
						name:     mwName,
						file:     pf.relPath,
						line:     line,
						controls: controls,
					})
				}
				return true
			}

			// 2. Router sub-groups: r.Route("/prefix", func(r chi.Router) { ... }) or r.Group(func(...) { ... })
			if (sel == "Route" || sel == "Group") && len(x.Args) > 0 {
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
				if bodyFn != nil {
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
					return false
				}
			}

			// 2b. Router mount: r.Mount("/prefix", subRouter)
			if sel == "Mount" && len(x.Args) >= 2 {
				if selExpr, ok := x.Fun.(*ast.SelectorExpr); ok {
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
				return false
			}

			// 3. HTTP route handlers (net/http, chi, gin, echo)
			if gb.tryExtractHTTPRoute(pf, owner, x, pkgPath, recvType, sel, routePrefix, mwByRecv[recvKey]) {
				return false
			}

			// 4. gRPC Register*Server(srv, impl)
			if gb.tryExtractGRPCServer(pf, x, sel, nil) {
				return false
			}

			// 5. MCP tool registration (AddTool, RegisterTool, NewTool)
			if gb.tryExtractMCPTool(pf, x, sel, nil) {
				return false
			}

			// 6. flag CLI entrypoint (flag.NewFlagSet / flag.Parse)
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
		}
		return true
	})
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

func (gb *graphBuilder) connectChain(entryID, targetID string, mws []middlewareRef, targetControls []string) []string {
	var acc []string
	prevID := entryID
	for _, mw := range mws {
		acc = append(acc, mw.controls...)
		scopedID := mw.id + "@" + entryID
		gb.addNode(graph.Node{
			ID:        scopedID,
			Layer:     graph.LayerMiddleware,
			Kind:      "middleware",
			Name:      mw.name,
			File:      mw.file,
			StartLine: mw.line,
			EndLine:   mw.line,
			Controls:  mw.controls,
		})
		gb.addEdge(graph.Edge{
			From:     prevID,
			To:       scopedID,
			Kind:     graph.EdgeRoutesTo,
			Controls: mw.controls,
		})
		prevID = scopedID
	}
	acc = append(acc, targetControls...)
	edgeKind := graph.EdgeRoutesTo
	if len(mws) > 0 {
		edgeKind = graph.EdgeGuards
	}
	gb.addEdge(graph.Edge{
		From:     prevID,
		To:       targetID,
		Kind:     edgeKind,
		Controls: acc,
	})
	return acc
}

func (gb *graphBuilder) collectInlineControls(pf *parsedFile, body *ast.BlockStmt) []string {
	if body == nil {
		return nil
	}
	var controls []string
	ast.Inspect(body, func(n ast.Node) bool {
		if x, ok := n.(*ast.CallExpr); ok {
			pkgPath, recvType, sel := gb.resolveCallSignature(pf, x)
			sym := sel
			if pkgPath != "" {
				sym = pkgPath + "." + sel
			}
			if recvType != "" {
				sym = recvType + "." + sel
			}
			for _, badge := range filterDomainControls(classifyControl(sym, gb.cfg)) {
				controls = append(controls, badge)
			}
		}
		return true
	})
	return controls
}

func (gb *graphBuilder) enclosingFuncKey(pf *parsedFile, pos token.Pos) string {
	if pf == nil || !pos.IsValid() {
		return ""
	}
	for _, decl := range pf.file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name == nil {
			continue
		}
		if pos >= fd.Pos() && pos <= fd.End() {
			return makeFuncKey(pf.pkgPath, receiverTypeName(fd.Recv), fd.Name.Name)
		}
	}
	return ""
}

func (gb *graphBuilder) traceBlock(pf *parsedFile, ownerKey string, body *ast.BlockStmt, callerID string, inheritedControls []string, visited map[string]bool, depth int) {
	if body == nil || depth > maxCallDepth {
		return
	}
	if ownerKey == "" {
		ownerKey = gb.enclosingFuncKey(pf, body.Pos())
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if badges, insecure, isTLS := gb.inspectTLSConfigLiteral(pf, body, x); isTLS {
				line := pf.fset.Position(x.Pos()).Line
				sinkID := fmt.Sprintf("sink:tls:tls.Config:%s:%d", pf.relPath, line)
				var meta map[string]string
				if insecure {
					meta = map[string]string{"insecure_skip_verify": "true"}
				}
				gb.addNode(graph.Node{
					ID:        sinkID,
					Layer:     graph.LayerSink,
					Kind:      "sink",
					SinkClass: graph.SinkTLS,
					Name:      "tls.Config",
					File:      pf.relPath,
					StartLine: line,
					EndLine:   line,
					Controls:  badges,
					Metadata:  meta,
				})
				allControls := append([]string(nil), inheritedControls...)
				allControls = append(allControls, badges...)
				unguarded := insecure || len(allControls) == 0
				gb.addEdge(graph.Edge{
					From:          callerID,
					To:            sinkID,
					Kind:          graph.EdgeReadsWrites,
					Controls:      allControls,
					UnguardedRisk: unguarded,
				})
			}
		case *ast.CallExpr:
			pkgPath, recvType, sel := gb.resolveCallSignatureInScope(pf, ownerKey, x)
			if isNoisePackage(pkgPath) {
				return true
			}
			if recvType == "" && pkgPath == "os" && sel == "OpenRoot" {
				line := pf.fset.Position(x.Pos()).Line
				ctrlID := fmt.Sprintf("control:open_root:%s:%d", pf.relPath, line)
				gb.addNode(graph.Node{
					ID:        ctrlID,
					Layer:     graph.LayerMiddleware,
					Kind:      "control",
					Name:      "os.OpenRoot",
					File:      pf.relPath,
					StartLine: line,
					EndLine:   line,
					Controls:  []string{"open_root"},
				})
				gb.addEdge(graph.Edge{
					From:     callerID,
					To:       ctrlID,
					Kind:     graph.EdgeCalls,
					Controls: []string{"open_root"},
				})
				return true
			}
			var firstLit string
			var hasFirstLit bool
			if len(x.Args) > 0 {
				firstLit, hasFirstLit = stringLitValue(x.Args[0])
			}
			// Check sinks first.
			if sinkClass, sinkBadges, ok := classifySink(pkgPath, recvType, sel, firstLit, hasFirstLit, gb.cfg); ok {
				line := pf.fset.Position(x.Pos()).Line
				sinkLabel := sel
				if recvType != "" {
					sinkLabel = recvType + "." + sel
				} else if pkgPath != "" {
					sinkLabel = pkgPath + "." + sel
				}
				sinkMeta := classifySinkMetadata(pkgPath, recvType, sel)
				sinkID := fmt.Sprintf("sink:%s:%s:%s:%d", sinkClass, sinkLabel, pf.relPath, line)
				gb.addNode(graph.Node{
					ID:        sinkID,
					Layer:     graph.LayerSink,
					Kind:      "sink",
					SinkClass: sinkClass,
					Name:      sinkLabel,
					File:      pf.relPath,
					StartLine: line,
					EndLine:   line,
					Controls:  sinkBadges,
					Metadata:  sinkMeta,
				})
				allControls := append([]string(nil), inheritedControls...)
				allControls = append(allControls, sinkBadges...)
				gb.addEdge(graph.Edge{
					From:          callerID,
					To:            sinkID,
					Kind:          graph.EdgeReadsWrites,
					Controls:      allControls,
					UnguardedRisk: len(allControls) == 0,
				})
				return true
			}

			// Follow intra-repo function/method calls to LayerDomain nodes.
			if callee := gb.resolveCallToFuncDefInScope(pf, ownerKey, x); callee != nil {
				calleeID := "domain:" + callee.key
				calleeControls := append(filterDomainControls(classifyControl(callee.name, gb.cfg)), gb.collectInlineControls(callee.pf, callee.decl.Body)...)
				gb.addNode(graph.Node{
					ID:        calleeID,
					Layer:     graph.LayerDomain,
					Kind:      "func",
					Name:      callee.key,
					File:      callee.pf.relPath,
					StartLine: callee.startLine,
					EndLine:   callee.endLine,
					Controls:  calleeControls,
				})
				merged := append([]string(nil), inheritedControls...)
				merged = append(merged, calleeControls...)
				gb.addEdge(graph.Edge{
					From:     callerID,
					To:       calleeID,
					Kind:     graph.EdgeCalls,
					Controls: merged,
				})
				visitKey := traceVisitKey(callee.key, len(merged) == 0)
				if !visited[visitKey] {
					visited[visitKey] = true
					gb.traceBlock(callee.pf, callee.key, callee.decl.Body, calleeID, merged, visited, depth+1)
				}
			}
		}
		return true
	})
}

func filterDomainControls(badges []string) []string {
	if len(badges) == 0 {
		return nil
	}
	var out []string
	for _, b := range badges {
		if b != "open_root" && b != "tls_strict" {
			out = append(out, b)
		}
	}
	return out
}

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

func (gb *graphBuilder) inspectTLSConfigLiteral(pf *parsedFile, body *ast.BlockStmt, lit *ast.CompositeLit) (badges []string, insecure bool, isTLS bool) {
	if !gb.isTLSConfigComposite(pf, lit) {
		return nil, false, false
	}

	var hasStrictMin, hasWeakOrDyn, insecureTrue, insecureDynamic bool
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
				insecureTrue = true
			} else if dyn {
				insecureDynamic = true
			}
		case "MinVersion":
			strict, weak, isZero := classifyTLSVersionExpr(kv.Value)
			if strict {
				hasStrictMin = true
			} else if weak || isZero {
				hasWeakOrDyn = true
				hasStrictMin = false
			} else {
				hasWeakOrDyn = true
				hasStrictMin = false
			}
		case "MaxVersion":
			strict, weak, isZero := classifyTLSVersionExpr(kv.Value)
			if weak || (!strict && !isZero) {
				hasWeakOrDyn = true
			}
		}
	}

	if body != nil {
		boundVar := findAssignedIdentForComposite(body, lit)
		if boundVar != "" {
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
				if n.Pos() <= lit.Pos() {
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
									hasWeakOrDyn = true
									hasStrictMin = false
								}
							}
							continue
						}
						if !aliases[id.Name] {
							continue
						}
						if i >= len(s.Rhs) {
							continue
						}
						rhs := s.Rhs[i]
						switch sel.Sel.Name {
						case "InsecureSkipVerify":
							t, _, dyn := classifyBoolLiteralExpr(rhs)
							if t {
								insecureTrue = true
							} else if dyn {
								insecureDynamic = true
							}
						case "MinVersion":
							strict, weak, isZero := classifyTLSVersionExpr(rhs)
							if weak || isZero || !strict {
								hasWeakOrDyn = true
								hasStrictMin = false
							} else if topLevelStmts[s] && !hasWeakOrDyn {
								hasStrictMin = true
							}
						case "MaxVersion":
							strict, weak, isZero := classifyTLSVersionExpr(rhs)
							if weak || (!strict && !isZero) {
								hasWeakOrDyn = true
							}
						}
					}
				}
				return true
			})
			if passedToExternalHelper {
				hasStrictMin = false
			}
		}
	}

	if insecureTrue {
		return nil, true, true
	}
	if insecureDynamic || hasWeakOrDyn {
		return nil, false, true
	}
	if hasStrictMin {
		return []string{"tls_strict"}, false, true
	}
	return nil, false, true
}

func isValidGoType(t types.Type) bool {
	if t == nil {
		return false
	}
	if b, ok := t.(*types.Basic); ok && b.Kind() == types.Invalid {
		return false
	}
	return !strings.Contains(t.String(), "invalid type")
}

func (gb *graphBuilder) resolveCallSignature(pf *parsedFile, call *ast.CallExpr) (pkgPath, recvType, sel string) {
	return gb.resolveCallSignatureInScope(pf, "", call)
}

func (gb *graphBuilder) resolveCallSignatureInScope(pf *parsedFile, ownerKey string, call *ast.CallExpr) (pkgPath, recvType, sel string) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		sel = fn.Name
		if pf.types != nil {
			if obj := pf.types.Uses[fn]; obj != nil && obj.Pkg() != nil && isValidGoType(obj.Type()) {
				pkgPath = obj.Pkg().Path()
			}
		}
		if pkgPath == "" {
			pkgPath = pf.pkgPath
		}
	case *ast.SelectorExpr:
		sel = fn.Sel.Name
		if pf.types != nil {
			if obj := pf.types.Uses[fn.Sel]; obj != nil && isValidGoType(obj.Type()) {
				if fnObj, ok := obj.(*types.Func); ok {
					sig, _ := fnObj.Type().(*types.Signature)
					if sig != nil && sig.Recv() != nil && isValidGoType(sig.Recv().Type()) {
						recvType = sig.Recv().Type().String()
					}
				}
				if obj.Pkg() != nil {
					pkgPath = obj.Pkg().Path()
				}
			}
			if recvType == "" {
				if tv, ok := pf.types.Types[fn.X]; ok && isValidGoType(tv.Type) {
					recvType = tv.Type.String()
				}
			}
		}
		if id, ok := fn.X.(*ast.Ident); ok {
			if impPath, exists := pf.imports[id.Name]; exists && pkgPath == "" {
				pkgPath = impPath
			}
			if recvType == "" && pkgPath == "" && pf.astVarTypes != nil {
				if ownerKey != "" {
					recvType = pf.astVarTypes[ownerKey+"|"+id.Name]
				}
				if recvType == "" {
					recvType = pf.astVarTypes["|"+id.Name]
				}
			}
			if recvType == "" && pkgPath == "" {
				recvType = id.Name
			}
		} else if recvType == "" && pkgPath == "" {
			if hint := resolveASTValueExprType(pf, fn.X); hint != "" {
				recvType = hint
			}
		}
	}
	return pkgPath, recvType, sel
}

func (gb *graphBuilder) resolveCallToFuncDef(pf *parsedFile, call *ast.CallExpr) *funcDef {
	return gb.resolveCallToFuncDefInScope(pf, "", call)
}

func (gb *graphBuilder) resolveCallToFuncDefInScope(pf *parsedFile, ownerKey string, call *ast.CallExpr) *funcDef {
	if selExpr, ok := call.Fun.(*ast.SelectorExpr); ok {
		pkgPath, recvType, sel := gb.resolveCallSignatureInScope(pf, ownerKey, call)
		cleanRecv := stripPkgFromType(recvType)
		if pkgPath != "" {
			if def := gb.funcsByKey[makeFuncKey(pkgPath, cleanRecv, sel)]; def != nil {
				return def
			}
		}
		// If AST var type gave us e.g. "*example.com/app/db.Store", extract package prefix too.
		if recvType != "" {
			if recvPkg := pkgFromASTType(recvType); recvPkg != "" {
				if def := gb.funcsByKey[makeFuncKey(recvPkg, cleanRecv, sel)]; def != nil {
					return def
				}
			}
		}
		short := makeFuncKey("", cleanRecv, sel)
		if defs := gb.funcsByShort[short]; len(defs) == 1 {
			return defs[0]
		}
		if defs := gb.funcsByShort[sel]; len(defs) == 1 {
			return defs[0]
		}
		// Fallback for same-package selector where recvType wasn't resolved.
		if pf.pkgPath != "" {
			if def := gb.funcsByKey[makeFuncKey(pf.pkgPath, cleanRecv, sel)]; def != nil {
				return def
			}
		}
		_ = selExpr
		return nil
	}
	return gb.resolveExprToFuncDef(pf, call.Fun)
}

func pkgFromASTType(t string) string {
	t = strings.TrimPrefix(t, "*")
	if idx := strings.LastIndex(t, "."); idx > 0 {
		return t[:idx]
	}
	return ""
}

func (gb *graphBuilder) resolveExprToFuncDef(pf *parsedFile, expr ast.Expr) *funcDef {
	switch x := expr.(type) {
	case *ast.Ident:
		if def := gb.funcsByKey[makeFuncKey(pf.pkgPath, "", x.Name)]; def != nil {
			return def
		}
		if defs := gb.funcsByShort[x.Name]; len(defs) == 1 {
			return defs[0]
		}
	case *ast.SelectorExpr:
		pkgPath, recvType, sel := gb.resolveCallSignature(pf, &ast.CallExpr{Fun: x})
		cleanRecv := stripPkgFromType(recvType)
		if pkgPath != "" {
			if def := gb.funcsByKey[makeFuncKey(pkgPath, cleanRecv, sel)]; def != nil {
				return def
			}
		}
		short := makeFuncKey("", cleanRecv, sel)
		if defs := gb.funcsByShort[short]; len(defs) == 1 {
			return defs[0]
		}
		if defs := gb.funcsByShort[sel]; len(defs) == 1 {
			return defs[0]
		}
	}
	return nil
}

func traceVisitKey(funcKey string, unguarded bool) string {
	if unguarded {
		return funcKey + "|unguarded"
	}
	return funcKey + "|guarded"
}

func (gb *graphBuilder) inferExprType(pf *parsedFile, expr ast.Expr) (pkgPath, typeName string) {
	if pf.types != nil {
		if tv, ok := pf.types.Types[expr]; ok && isValidGoType(tv.Type) {
			t := tv.Type
			for {
				ptr, ok := t.(*types.Pointer)
				if !ok {
					break
				}
				t = ptr.Elem()
			}
			if named, ok := t.(*types.Named); ok && named.Obj() != nil {
				if named.Obj().Pkg() != nil {
					pkgPath = named.Obj().Pkg().Path()
				}
				return pkgPath, named.Obj().Name()
			}
			return "", stripPkgFromType(tv.Type.String())
		}
	}
	switch x := expr.(type) {
	case *ast.UnaryExpr:
		return gb.inferExprType(pf, x.X)
	case *ast.CompositeLit:
		return pf.pkgPath, exprTypeName(x.Type)
	}
	return "", ""
}

func stripPkgFromType(t string) string {
	t = strings.TrimPrefix(t, "*")
	if idx := strings.LastIndex(t, "."); idx >= 0 {
		return t[idx+1:]
	}
	return t
}

func (gb *graphBuilder) result() *extract.Result {
	nodes := make([]graph.Node, 0, len(gb.nodesMap))
	for _, n := range gb.nodesMap {
		nodes = append(nodes, n)
	}
	edges := make([]graph.Edge, 0, len(gb.edgesMap))
	for _, e := range gb.edgesMap {
		if _, ok := gb.nodesMap[e.From]; !ok {
			continue
		}
		if _, ok := gb.nodesMap[e.To]; !ok {
			continue
		}
		edges = append(edges, e)
	}
	return &extract.Result{
		Nodes:    nodes,
		Edges:    edges,
		Warnings: gb.warnings,
	}
}

func stringLitValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func exprName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		left := exprName(x.X)
		if left != "" {
			return left + "." + x.Sel.Name
		}
		return x.Sel.Name
	default:
		return ""
	}
}

func joinRoutePrefix(prefix, suffix string) string {
	if prefix == "" {
		return suffix
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(suffix, "/")
}
