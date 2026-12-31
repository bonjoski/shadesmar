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

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
	"golang.org/x/tools/go/packages"
)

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

	cfg := buildPackagesConfig(ctx, root, rootDir, evalRoot, req, allowedFiles)
	pkgs, loadErr := packages.Load(cfg, "./...")
	var warnings []string
	if loadErr != nil {
		warnings = append(warnings, fmt.Sprintf("go/packages fallback (%v)", loadErr))
	}

	modulePath := readGoModulePath(root)
	dirToPkgPath := make(map[string]string)
	cgoDegradedPkgs := make(map[string]bool)
	byRel := collectLoadedPackageFiles(pkgs, rootDir, evalRoot, allowedFiles, dirToPkgPath, cgoDegradedPkgs, &warnings)

	sortedAllowed := make([]string, 0, len(allowedFiles))
	for rel := range allowedFiles {
		sortedAllowed = append(sortedAllowed, rel)
	}
	slices.Sort(sortedAllowed)

	loadFallbackRootFiles(root, req.MaxFileBytes, modulePath, sortedAllowed, dirToPkgPath, cgoDegradedPkgs, byRel, &warnings)
	appendCGoDegradedWarnings(cgoDegradedPkgs, &warnings)

	out := make([]*parsedFile, 0, len(byRel))
	for _, rel := range sortedAllowed {
		if pf, ok := byRel[rel]; ok {
			out = append(out, pf)
		}
	}
	return out, warnings, nil
}

func buildPackagesConfig(ctx context.Context, root *os.Root, rootDir, evalRoot string, req extract.Request, allowedFiles map[string]bool) *packages.Config {
	return &packages.Config{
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
				defer func() { _ = f.Close() }()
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
}

func collectLoadedPackageFiles(
	pkgs []*packages.Package,
	rootDir, evalRoot string,
	allowedFiles map[string]bool,
	dirToPkgPath map[string]string,
	cgoDegradedPkgs map[string]bool,
	warnings *[]string,
) map[string]*parsedFile {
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
				*warnings = append(*warnings, fmt.Sprintf("%s: %s", pkg.PkgPath, pkgErr.Msg))
			}
		}
		if pkgHasCGoErr && pkg.PkgPath != "" {
			cgoDegradedPkgs[pkg.PkgPath] = true
		}

		for i, astFile := range pkg.Syntax {
			if astFile == nil || pkg.Fset == nil {
				continue
			}
			absPath := pkg.Fset.Position(astFile.Pos()).Filename
			if i < len(pkg.CompiledGoFiles) {
				absPath = pkg.CompiledGoFiles[i]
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
	return byRel
}

func loadFallbackRootFiles(
	root *os.Root,
	maxFileBytes int64,
	modulePath string,
	sortedAllowed []string,
	dirToPkgPath map[string]string,
	cgoDegradedPkgs map[string]bool,
	byRel map[string]*parsedFile,
	warnings *[]string,
) {
	// Parse any remaining allowed files via os.Root fallback (e.g., CGo files under CGO_ENABLED=0 or repos without go.mod).
	for _, rel := range sortedAllowed {
		if _, exists := byRel[rel]; exists {
			continue
		}
		pf, err := parseFileFromRoot(root, rel, maxFileBytes)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("parse %s: %v", rel, err))
			continue
		}
		pf.pkgPath = inferFallbackPkgPath(rel, pf.pkgName, modulePath, dirToPkgPath)
		if hasCGoMarkers(pf.file) {
			cgoDegradedPkgs[pf.pkgPath] = true
		}
		byRel[rel] = pf
	}
}

func appendCGoDegradedWarnings(cgoDegradedPkgs map[string]bool, warnings *[]string) {
	if len(cgoDegradedPkgs) == 0 {
		return
	}
	sortedPkgs := make([]string, 0, len(cgoDegradedPkgs))
	for p := range cgoDegradedPkgs {
		if p != "" {
			sortedPkgs = append(sortedPkgs, p)
		}
	}
	slices.Sort(sortedPkgs)
	for _, p := range sortedPkgs {
		*warnings = append(*warnings, fmt.Sprintf("cgo_degraded:%s: retained AST extraction under CGO_ENABLED=0 and GOPACKAGESDRIVER=off", p))
	}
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
	defer func() { _ = f.Close() }()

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
	defer func() { _ = f.Close() }()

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
