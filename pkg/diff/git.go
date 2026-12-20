package diff

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

const defaultGitTimeout = 30 * time.Second

// ValidateGitRef enforces a strict fail-closed ASCII allowlist on git ref names
// to block flag injection (e.g., --upload-pack=...), reflog syntax, and path traversal.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: git ref must not be empty", ErrInvalidGitRef)
	}
	if len(ref) > MaxGitRefLen {
		return fmt.Errorf("%w: git ref exceeds maximum length (%d)", ErrInvalidGitRef, MaxGitRefLen)
	}
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ".") || strings.HasPrefix(ref, "/") ||
		strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") {
		return fmt.Errorf("%w: rejected unsafe git ref %q", ErrInvalidGitRef, ref)
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") ||
		strings.Contains(ref, "/.") || strings.Contains(ref, ".lock/") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("%w: rejected unsafe git ref %q", ErrInvalidGitRef, ref)
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '.' || c == '_' || c == '-' || c == '/' || c == '~' || c == '^'
		if !isAlphaNum && !isAllowedPunct {
			return fmt.Errorf("%w: git ref %q contains disallowed character %q", ErrInvalidGitRef, ref, c)
		}
	}
	return nil
}

func isStrictHexSHA(sha string) bool {
	if len(sha) != 40 && len(sha) != 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateRepoRelPath(raw string) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') ||
		strings.ContainsRune(raw, '\x00') || strings.ContainsAny(raw, "\r\n") {
		return "", false
	}
	parts := strings.Split(raw, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return "", false
		}
	}
	return raw, true
}

func safeGitEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+6)
	for _, kv := range raw {
		if strings.HasPrefix(kv, "GIT_") || strings.HasPrefix(kv, "LD_") || strings.HasPrefix(kv, "DYLD_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_EXTERNAL_DIFF=",
		"LC_ALL=C",
	)
}

func safeGitArgs(absRepo string, extraOverrides []string, args ...string) []string {
	base := []string{
		"--no-pager",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.ext.allow=never",
		"-c", "diff.external=",
		"-c", "core.pager=cat",
		"-c", "core.attributesfile=/dev/null",
		"-c", "diff.noprefix=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "submodule.recurse=false",
		"-c", "core.quotepath=false",
	}
	base = append(base, extraOverrides...)
	base = append(base, "-C", absRepo)
	return append(base, args...)
}

type gitRepo struct {
	absRepo         string
	driverOverrides []string
}

func openHardenedGitRepo(ctx context.Context, absRepo string) (*gitRepo, error) {
	gr := &gitRepo{absRepo: absRepo}
	if err := gr.verifyContainment(ctx); err != nil {
		return nil, err
	}
	overrides, err := gr.collectDriverOverrides(ctx)
	if err != nil {
		return nil, err
	}
	gr.driverOverrides = overrides
	return gr, nil
}

func (gr *gitRepo) verifyContainment(ctx context.Context) error {
	// Reject explicit core.worktree pointing outside absRepo (e.g., /etc or /).
	wtOut, err := gr.runBoundedAllowExit1(ctx, 4096, "config", "--includes", "--null", "--get", "core.worktree")
	if err != nil {
		return fmt.Errorf("%w: inspect core.worktree: %v", ErrGitFailed, err)
	}
	if len(wtOut) > 0 {
		wt := strings.TrimRight(string(wtOut), "\x00\r\n")
		if wt != "" {
			return fmt.Errorf("%w: untrusted core.worktree %q blocked", ErrGitFailed, wt)
		}
	}

	topOut, err := gr.runBounded(ctx, 4096, "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	top := strings.TrimSpace(string(topOut))
	if top == "" || top == string(filepath.Separator) {
		return fmt.Errorf("%w: unsafe git toplevel %q", ErrGitFailed, top)
	}

	evalRepo, err := filepath.EvalSymlinks(gr.absRepo)
	if err != nil {
		evalRepo = filepath.Clean(gr.absRepo)
	}
	evalTop, err := filepath.EvalSymlinks(top)
	if err != nil {
		return fmt.Errorf("%w: resolve git toplevel %q: %v", ErrGitFailed, top, err)
	}
	if evalRepo != evalTop && !strings.HasPrefix(evalRepo, evalTop+string(filepath.Separator)) {
		return fmt.Errorf("%w: git worktree %q escapes repository root %q", ErrGitFailed, evalTop, evalRepo)
	}

	dotGit := filepath.Join(evalTop, ".git")
	info, lerr := os.Lstat(dotGit)
	if lerr != nil {
		return fmt.Errorf("%w: inspect .git at %q: %v", ErrGitFailed, dotGit, lerr)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		resolvedGit, rerr := filepath.EvalSymlinks(dotGit)
		if rerr != nil || !isSubpathOrEqual(resolvedGit, evalTop) {
			return fmt.Errorf("%w: .git symlink escapes repository root", ErrGitFailed)
		}
	}

	dirsOut, err := gr.runBounded(ctx, 8192, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
	if err != nil {
		return err
	}
	dirLines := strings.Split(strings.TrimSpace(string(dirsOut)), "\n")
	if len(dirLines) != 2 {
		return fmt.Errorf("%w: unexpected git-dir output", ErrGitFailed)
	}
	evalGitDir, err := filepath.EvalSymlinks(strings.TrimSpace(dirLines[0]))
	if err != nil {
		return fmt.Errorf("%w: resolve git-dir: %v", ErrGitFailed, err)
	}
	evalCommonDir, err := filepath.EvalSymlinks(strings.TrimSpace(dirLines[1]))
	if err != nil {
		return fmt.Errorf("%w: resolve git-common-dir: %v", ErrGitFailed, err)
	}

	if isSubpathOrEqual(evalGitDir, evalTop) && isSubpathOrEqual(evalCommonDir, evalTop) {
		return nil
	}

	// Only allow an external git-dir when .git is a regular file belonging to a linked worktree
	// whose <git-dir>/gitdir back-pointer verifies ownership of this exact checkout.
	if !info.Mode().IsRegular() || evalGitDir == evalCommonDir {
		return fmt.Errorf("%w: git-dir %q escapes repository root %q", ErrGitFailed, evalGitDir, evalTop)
	}
	worktreePrefix := evalCommonDir + string(filepath.Separator) + "worktrees" + string(filepath.Separator)
	if !strings.HasPrefix(evalGitDir, worktreePrefix) {
		return fmt.Errorf("%w: external git-dir %q is not a linked worktree", ErrGitFailed, evalGitDir)
	}
	backPtrPath := filepath.Join(evalGitDir, "gitdir")
	bpInfo, bperr := os.Lstat(backPtrPath)
	if bperr != nil || !bpInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: linked worktree missing valid gitdir back-pointer", ErrGitFailed)
	}
	rawBackPtr, rerr := os.ReadFile(backPtrPath)
	if rerr != nil {
		return fmt.Errorf("%w: read linked worktree back-pointer: %v", ErrGitFailed, rerr)
	}
	backTarget := strings.TrimSpace(string(rawBackPtr))
	evalBackParent, perr := filepath.EvalSymlinks(filepath.Dir(backTarget))
	if perr != nil || filepath.Base(backTarget) != ".git" || evalBackParent != evalTop {
		return fmt.Errorf("%w: external git-dir back-pointer %q does not match %q", ErrGitFailed, backTarget, dotGit)
	}
	return nil
}

func isSubpathOrEqual(candidate, root string) bool {
	return candidate == root || strings.HasPrefix(candidate, root+string(filepath.Separator))
}

func (gr *gitRepo) collectDriverOverrides(ctx context.Context) ([]string, error) {
	raw, err := gr.runBoundedAllowExit1(ctx, 1<<20, "config", "--includes", "--null", "--name-only", "--get-regexp", `^(filter|diff)\.`)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect git drivers: %v", ErrGitFailed, err)
	}
	if len(raw) == 0 {
		return nil, nil
	}

	filterDrivers := make(map[string]bool)
	diffDrivers := make(map[string]bool)
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		key := string(entry)
		if strings.ContainsAny(key, "\r\n=") {
			return nil, fmt.Errorf("%w: unsafe git driver config key %q blocked", ErrGitFailed, key)
		}
		switch {
		case strings.HasPrefix(key, "filter."):
			rest := strings.TrimPrefix(key, "filter.")
			dot := strings.LastIndexByte(rest, '.')
			if dot <= 0 {
				return nil, fmt.Errorf("%w: unsupported filter driver config key %q blocked", ErrGitFailed, key)
			}
			filterDrivers[rest[:dot]] = true
		case strings.HasPrefix(key, "diff."):
			rest := strings.TrimPrefix(key, "diff.")
			dot := strings.LastIndexByte(rest, '.')
			if dot == 0 {
				return nil, fmt.Errorf("%w: unsupported diff driver config key %q blocked", ErrGitFailed, key)
			}
			if dot > 0 {
				diffDrivers[rest[:dot]] = true
			}
		}
	}

	var overrides []string
	fNames := make([]string, 0, len(filterDrivers))
	for d := range filterDrivers {
		fNames = append(fNames, d)
	}
	slices.Sort(fNames)
	for _, drv := range fNames {
		overrides = append(overrides,
			"-c", "filter."+drv+".clean=",
			"-c", "filter."+drv+".smudge=",
			"-c", "filter."+drv+".process=",
			"-c", "filter."+drv+".required=false",
		)
	}

	dNames := make([]string, 0, len(diffDrivers))
	for d := range diffDrivers {
		dNames = append(dNames, d)
	}
	slices.Sort(dNames)
	for _, drv := range dNames {
		overrides = append(overrides,
			"-c", "diff."+drv+".command=",
			"-c", "diff."+drv+".textconv=",
		)
	}
	return overrides, nil
}

func withGitTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultGitTimeout)
}

type boundedWriter struct {
	buf   bytes.Buffer
	limit int64
	over  bool
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		return len(p), nil
	}
	rem := w.limit - int64(w.buf.Len())
	if int64(len(p)) > rem {
		if rem > 0 {
			_, _ = w.buf.Write(p[:rem])
		}
		w.over = true
		return 0, fmt.Errorf("output exceeds %d bytes", w.limit)
	}
	return w.buf.Write(p)
}

func (gr *gitRepo) runBounded(ctx context.Context, maxBytes int64, args ...string) ([]byte, error) {
	out, _, err := gr.execBounded(ctx, maxBytes, false, args...)
	return out, err
}

func (gr *gitRepo) runBoundedAllowExit1(ctx context.Context, maxBytes int64, args ...string) ([]byte, error) {
	out, exit1, err := gr.execBounded(ctx, maxBytes, true, args...)
	if exit1 {
		return nil, nil
	}
	return out, err
}

func (gr *gitRepo) execBounded(ctx context.Context, maxBytes int64, allowExit1 bool, args ...string) ([]byte, bool, error) {
	runCtx, cancel := withGitTimeout(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "git", safeGitArgs(gr.absRepo, gr.driverOverrides, args...)...)
	cmd.Env = safeGitEnv()
	stdout := &boundedWriter{limit: maxBytes}
	stderr := &boundedWriter{limit: 16 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		if allowExit1 {
			var ee *exec.ExitError
			if ok := asExitError(err, &ee); ok && ee.ExitCode() == 1 {
				return nil, true, nil
			}
		}
		if stdout.over {
			return nil, false, fmt.Errorf("%w: git stdout exceeded %d byte cap", ErrGitFailed, maxBytes)
		}
		errMsg := strings.TrimSpace(stderr.buf.String())
		if errMsg != "" {
			return nil, false, fmt.Errorf("%w: %v (%s)", ErrGitFailed, err, errMsg)
		}
		return nil, false, fmt.Errorf("%w: %v", ErrGitFailed, err)
	}
	return stdout.buf.Bytes(), false, nil
}

func asExitError(err error, target **exec.ExitError) bool {
	for err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			*target = ee
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func (gr *gitRepo) resolveCommitSHA(ctx context.Context, ref string) (string, error) {
	if err := ValidateGitRef(ref); err != nil {
		return "", err
	}
	out, err := gr.runBounded(ctx, 4096, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	if !isStrictHexSHA(sha) {
		return "", fmt.Errorf("%w: unexpected resolved SHA %q for ref %q", ErrGitFailed, sha, ref)
	}
	return sha, nil
}

type lsTreeEntry struct {
	Mode string
	Type string
	SHA  string
	Size int64
	Path string
}

// ParseLsTreeRecords parses NUL-delimited `git ls-tree -r -l -z` records and separates
// unsafe/non-blob entries (symlinks, submodules, escaping paths) into warnings.
func ParseLsTreeRecords(raw []byte) ([]lsTreeEntry, []string, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}

	var entries []lsTreeEntry
	var warnings []string

	pos := 0
	for pos < len(raw) {
		nulIdx := bytes.IndexByte(raw[pos:], 0)
		var rec []byte
		if nulIdx < 0 {
			rec = raw[pos:]
			pos = len(raw)
		} else {
			rec = raw[pos : pos+nulIdx]
			pos += nulIdx + 1
		}
		if len(rec) == 0 {
			continue
		}

		tabIdx := bytes.IndexByte(rec, '\t')
		if tabIdx <= 0 || tabIdx == len(rec)-1 {
			return nil, warnings, fmt.Errorf("%w: malformed ls-tree record", ErrGitFailed)
		}
		meta := string(rec[:tabIdx])
		rawPath := string(rec[tabIdx+1:])

		fields := strings.Fields(meta)
		if len(fields) != 4 {
			return nil, warnings, fmt.Errorf("%w: unexpected ls-tree metadata fields %q", ErrGitFailed, meta)
		}
		mode, objType, sha, sizeStr := fields[0], fields[1], fields[2], fields[3]
		if !isStrictHexSHA(sha) {
			return nil, warnings, fmt.Errorf("%w: invalid object SHA %q in ls-tree", ErrGitFailed, sha)
		}

		rel, ok := validateRepoRelPath(rawPath)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("snapshot: skipped unsafe path %q", rawPath))
			continue
		}
		if mode == "120000" {
			warnings = append(warnings, fmt.Sprintf("snapshot: skipped symlink %s", rel))
			continue
		}
		if objType != "blob" || mode == "160000" || (mode != "100644" && mode != "100755") {
			warnings = append(warnings, fmt.Sprintf("snapshot: skipped non-regular entry %s (%s/%s)", rel, mode, objType))
			continue
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size < 0 {
			return nil, warnings, fmt.Errorf("%w: invalid blob size %q for %s", ErrGitFailed, sizeStr, rel)
		}

		entries = append(entries, lsTreeEntry{
			Mode: mode,
			Type: objType,
			SHA:  sha,
			Size: size,
			Path: rel,
		})
	}
	return entries, warnings, nil
}

func shouldIgnoreSnapshotDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, seg := range parts[:len(parts)-1] {
		switch seg {
		case ".git", "vendor", "dist", "node_modules":
			return true
		}
	}
	return false
}

func isSnapshotTargetFile(rel, configRel string, includeTests bool) (isConfig bool, keep bool) {
	if shouldIgnoreSnapshotDir(rel) {
		return false, false
	}
	if configRel != "" && rel == configRel {
		return true, true
	}
	if configRel == "" && rel == ".shadesmar.yaml" {
		return true, true
	}
	base := filepath.Base(rel)
	if base == "go.mod" || base == "go.sum" {
		return false, true
	}
	if strings.HasSuffix(rel, ".go") {
		if !includeTests && strings.HasSuffix(base, "_test.go") {
			return false, false
		}
		return false, true
	}
	return false, false
}

func (gr *gitRepo) materializeGitTree(ctx context.Context, commitSHA string, req extract.Request) (tmpDir string, warnings []string, cleanup func(), err error) {
	cleanup = func() {}
	if !isStrictHexSHA(commitSHA) {
		return "", nil, cleanup, fmt.Errorf("%w: invalid commit SHA %q", ErrGitFailed, commitSHA)
	}

	rawTree, err := gr.runBounded(ctx, MaxGitOutputBytes, "ls-tree", "-r", "-l", "-z", commitSHA)
	if err != nil {
		return "", nil, cleanup, err
	}
	entries, treeWarns, err := ParseLsTreeRecords(rawTree)
	warnings = append(warnings, treeWarns...)
	if err != nil {
		return "", warnings, cleanup, err
	}

	maxFileBytes := req.MaxFileBytes
	if maxFileBytes <= 0 || maxFileBytes > graph.MaxFileBytes {
		maxFileBytes = graph.MaxFileBytes
	}
	configRel := ""
	if strings.TrimSpace(req.ConfigPath) != "" {
		clean := filepath.ToSlash(filepath.Clean(req.ConfigPath))
		if valid, ok := validateRepoRelPath(clean); ok {
			configRel = valid
		} else {
			return "", warnings, cleanup, fmt.Errorf("invalid config path %q", req.ConfigPath)
		}
	}

	selected := make([]lsTreeEntry, 0)
	bySHA := make(map[string][]lsTreeEntry)
	seenFoldPaths := make(map[string]string)
	seenFoldDirs := make(map[string]string)
	var totalBytes int64
	goFiles := 0
	batchCeiling := max(maxFileBytes, int64(graph.MaxConfigBytes))

	for _, ent := range entries {
		isCfg, keep := isSnapshotTargetFile(ent.Path, configRel, req.IncludeTests)
		if !keep {
			continue
		}
		limit := maxFileBytes
		if isCfg {
			limit = graph.MaxConfigBytes
		}
		if ent.Size > limit {
			warnings = append(warnings, fmt.Sprintf("snapshot: skipped oversized file %s (%d bytes > %d)", ent.Path, ent.Size, limit))
			continue
		}
		if hasCaseCollision(ent.Path, seenFoldPaths, seenFoldDirs) {
			warnings = append(warnings, fmt.Sprintf("snapshot: skipped case-colliding path %s", ent.Path))
			continue
		}
		if strings.HasSuffix(ent.Path, ".go") {
			if req.MaxFiles > 0 && goFiles >= req.MaxFiles {
				return "", warnings, cleanup, fmt.Errorf("%w (%d)", extract.ErrMaxFilesExceeded, req.MaxFiles)
			}
			goFiles++
		}
		if len(selected) >= MaxSnapshotFiles {
			warnings = append(warnings, fmt.Sprintf("snapshot: file limit reached (%d); truncating remaining files", MaxSnapshotFiles))
			break
		}
		if totalBytes+ent.Size > MaxSnapshotBytes {
			warnings = append(warnings, fmt.Sprintf("snapshot: total byte limit reached (%d); truncating remaining files", MaxSnapshotBytes))
			break
		}
		recordSnapshotPath(ent.Path, seenFoldPaths, seenFoldDirs)
		totalBytes += ent.Size
		selected = append(selected, ent)
		bySHA[ent.SHA] = append(bySHA[ent.SHA], ent)
	}

	if len(selected) == 0 {
		return "", warnings, cleanup, nil
	}

	tmpDir, err = os.MkdirTemp("", "shadesmar-snap-*")
	if err != nil {
		return "", warnings, cleanup, fmt.Errorf("create snapshot dir: %w", err)
	}
	cleanup = func() {
		_ = os.RemoveAll(tmpDir)
	}

	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		cleanup()
		return "", warnings, func() {}, fmt.Errorf("open snapshot root: %w", err)
	}
	defer root.Close()

	uniqueSHAs := make([]string, 0, len(bySHA))
	for sha := range bySHA {
		uniqueSHAs = append(uniqueSHAs, sha)
	}
	slices.Sort(uniqueSHAs)

	if err := gr.fetchAndWriteBlobs(ctx, root, uniqueSHAs, bySHA, batchCeiling); err != nil {
		cleanup()
		return "", warnings, func() {}, err
	}
	return tmpDir, warnings, cleanup, nil
}

func hasCaseCollision(rel string, seenFiles, seenDirs map[string]string) bool {
	fold := strings.ToLower(rel)
	if prev, ok := seenFiles[fold]; ok && prev != rel {
		return true
	}
	if _, isDir := seenDirs[fold]; isDir {
		return true
	}
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		pFold := strings.ToLower(prefix)
		if _, isFile := seenFiles[pFold]; isFile {
			return true
		}
		if prevDir, ok := seenDirs[pFold]; ok && prevDir != prefix {
			return true
		}
	}
	return false
}

func recordSnapshotPath(rel string, seenFiles, seenDirs map[string]string) {
	seenFiles[strings.ToLower(rel)] = rel
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		seenDirs[strings.ToLower(prefix)] = prefix
	}
}

func (gr *gitRepo) fetchAndWriteBlobs(ctx context.Context, root *os.Root, shas []string, bySHA map[string][]lsTreeEntry, batchCeiling int64) error {
	runCtx, cancel := withGitTimeout(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "git", safeGitArgs(gr.absRepo, gr.driverOverrides, "cat-file", "--batch")...)
	cmd.Env = safeGitEnv()
	stderr := &boundedWriter{limit: 16 << 10}
	cmd.Stderr = stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("%w: cat-file stdin pipe: %v", ErrGitFailed, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("%w: cat-file stdout pipe: %v", ErrGitFailed, err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: start git cat-file: %v", ErrGitFailed, err)
	}

	writeErrCh := make(chan error, 1)
	go func() {
		defer stdin.Close()
		for _, sha := range shas {
			if _, werr := io.WriteString(stdin, sha+"\n"); werr != nil {
				writeErrCh <- werr
				return
			}
		}
		writeErrCh <- nil
	}()

	reader := bufio.NewReader(stdout)
	for _, expectedSHA := range shas {
		data, berr := readBatchBlob(reader, expectedSHA, bySHA[expectedSHA][0].Size, batchCeiling)
		if berr != nil {
			cancel()
			_ = cmd.Wait()
			return berr
		}
		if werr := writeBlobTargets(root, bySHA[expectedSHA], data); werr != nil {
			cancel()
			_ = cmd.Wait()
			return werr
		}
	}

	if werr := <-writeErrCh; werr != nil {
		_ = cmd.Wait()
		return fmt.Errorf("%w: write cat-file batch stdin: %v", ErrGitFailed, werr)
	}
	if err := cmd.Wait(); err != nil {
		errMsg := strings.TrimSpace(stderr.buf.String())
		if errMsg != "" {
			return fmt.Errorf("%w: cat-file wait: %v (%s)", ErrGitFailed, err, errMsg)
		}
		return fmt.Errorf("%w: cat-file wait: %v", ErrGitFailed, err)
	}
	return nil
}

func readBatchBlob(reader *bufio.Reader, expectedSHA string, expectedSize, maxFileBytes int64) ([]byte, error) {
	headerLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("%w: read cat-file header for %s: %v", ErrGitFailed, expectedSHA, err)
	}
	header := strings.TrimSuffix(headerLine, "\n")
	parts := strings.Fields(header)
	if len(parts) != 3 || parts[0] != expectedSHA || parts[1] != "blob" {
		return nil, fmt.Errorf("%w: unexpected cat-file header %q", ErrGitFailed, header)
	}
	size, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || size < 0 || size > maxFileBytes || size != expectedSize {
		return nil, fmt.Errorf("%w: invalid blob size %q for %s (expected %d)", ErrGitFailed, parts[2], expectedSHA, expectedSize)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(reader, data); err != nil {
		return nil, fmt.Errorf("%w: read blob body %s: %v", ErrGitFailed, expectedSHA, err)
	}
	trail, err := reader.ReadByte()
	if err != nil || trail != '\n' {
		return nil, fmt.Errorf("%w: missing trailing newline for blob %s", ErrGitFailed, expectedSHA)
	}
	return data, nil
}

func writeBlobTargets(root *os.Root, targets []lsTreeEntry, data []byte) error {
	for _, target := range targets {
		dir := filepath.ToSlash(filepath.Dir(target.Path))
		if dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("mkdir %q in snapshot: %w", dir, err)
			}
		}
		if err := root.WriteFile(target.Path, data, 0o600); err != nil {
			return fmt.Errorf("write %q in snapshot: %w", target.Path, err)
		}
	}
	return nil
}

func (gr *gitRepo) collectGitChanges(ctx context.Context, baseSHA, headSHA, configPath string) (*RepoChanges, error) {
	changes := &RepoChanges{
		TouchedLines:      make(map[string][]LineRange),
		NewUntrackedFiles: make(map[string]bool),
	}

	nameStatusArgs := []string{"diff", "--relative", "--name-status", "--no-ext-diff", "--no-textconv", "--no-renames", "-z", baseSHA}
	patchArgs := []string{"diff", "--relative", "--unified=0", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", baseSHA}
	if headSHA != "" {
		nameStatusArgs = append(nameStatusArgs, headSHA)
		patchArgs = append(patchArgs, headSHA)
	}
	nameStatusArgs = append(nameStatusArgs, "--")
	patchArgs = append(patchArgs, "--", "*.go", ":(glob)**/.shadesmar.yaml", ":(glob)**/go.mod", ":(glob)**/go.sum")
	if cleanCfg := strings.TrimSpace(configPath); cleanCfg != "" {
		if rel, ok := validateRepoRelPath(filepath.ToSlash(filepath.Clean(cleanCfg))); ok {
			patchArgs = append(patchArgs, rel)
		}
	}

	rawStatus, err := gr.runBounded(ctx, MaxGitOutputBytes, nameStatusArgs...)
	if err != nil {
		return nil, err
	}
	parsedFiles, statusWarns := parseNameStatusRecords(rawStatus)
	changes.ChangedFiles = append(changes.ChangedFiles, parsedFiles...)
	changes.Warnings = append(changes.Warnings, statusWarns...)

	rawPatch, err := gr.runBounded(ctx, MaxGitOutputBytes, patchArgs...)
	if err != nil {
		return nil, err
	}
	hunks, err := ParseUnifiedDiffHunks(rawPatch)
	if err != nil {
		return nil, err
	}
	for p, ranges := range hunks {
		changes.TouchedLines[p] = append(changes.TouchedLines[p], ranges...)
	}

	if headSHA == "" {
		rawUntracked, uerr := gr.runBounded(ctx, MaxGitOutputBytes, "ls-files", "--others", "--exclude-standard", "-z")
		if uerr != nil {
			return nil, uerr
		}
		seen := make(map[string]bool, len(changes.ChangedFiles))
		for _, cf := range changes.ChangedFiles {
			seen[cf.Path] = true
		}
		for _, rawPath := range bytes.Split(rawUntracked, []byte{0}) {
			if len(rawPath) == 0 {
				continue
			}
			rel, ok := validateRepoRelPath(string(rawPath))
			if !ok {
				changes.Warnings = append(changes.Warnings, fmt.Sprintf("diff: skipped unsafe untracked path %q", string(rawPath)))
				continue
			}
			changes.NewUntrackedFiles[rel] = true
			if !seen[rel] {
				seen[rel] = true
				changes.ChangedFiles = append(changes.ChangedFiles, ChangedFile{
					Path:   rel,
					Status: graph.DiffAdded,
				})
			}
		}
	}

	slices.SortFunc(changes.ChangedFiles, func(a, b ChangedFile) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	changes.Warnings = dedupStrings(changes.Warnings)
	return changes, nil
}

func parseNameStatusRecords(raw []byte) ([]ChangedFile, []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	tokens := bytes.Split(raw, []byte{0})
	var out []ChangedFile
	var warnings []string

	for i := 0; i < len(tokens); i++ {
		tok := string(tokens[i])
		if tok == "" {
			continue
		}
		if i+1 >= len(tokens) {
			break
		}
		statusCode := tok[0]
		pathTok := string(tokens[i+1])
		i++

		// Defensive handling if a rename/copy token appears despite --no-renames.
		if (statusCode == 'R' || statusCode == 'C') && i+1 < len(tokens) {
			pathTok = string(tokens[i+1])
			i++
		}

		rel, ok := validateRepoRelPath(pathTok)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("diff: skipped unsafe changed path %q", pathTok))
			continue
		}

		var st graph.DiffState
		switch statusCode {
		case 'A', 'C':
			st = graph.DiffAdded
		case 'D':
			st = graph.DiffRemoved
		default:
			st = graph.DiffModified
		}
		out = append(out, ChangedFile{Path: rel, Status: st})
	}
	return out, warnings
}

// ParseUnifiedDiffHunks parses `git diff --unified=0` output using hunk line-count
// tracking so content lines matching header prefixes (e.g. `+++ b/evil` or `@@ `)
// inside file diffs cannot spoof file paths or hunk headers.
func ParseUnifiedDiffHunks(raw []byte) (map[string][]LineRange, error) {
	out := make(map[string][]LineRange)
	if len(raw) == 0 {
		return out, nil
	}

	reader := bufio.NewReader(bytes.NewReader(raw))

	var (
		curFile string
		inHunk  bool
		remOld  int
		remNew  int
	)

	for {
		rawLine, err := reader.ReadBytes('\n')
		if len(rawLine) == 0 && err == io.EOF {
			break
		}
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("%w: read diff output: %v", ErrGitFailed, err)
		}
		line := strings.TrimSuffix(strings.TrimSuffix(string(rawLine), "\n"), "\r")

		if inHunk {
			switch {
			case strings.HasPrefix(line, "\\"):
				// "\ No newline at end of file" does not consume old or new line counts.
			case strings.HasPrefix(line, "+"):
				if remNew == 0 {
					return nil, fmt.Errorf("%w: unexpected '+' line after new hunk lines exhausted", ErrGitFailed)
				}
				remNew--
			case strings.HasPrefix(line, "-"):
				if remOld == 0 {
					return nil, fmt.Errorf("%w: unexpected '-' line after old hunk lines exhausted", ErrGitFailed)
				}
				remOld--
			case strings.HasPrefix(line, " "):
				if remOld == 0 || remNew == 0 {
					return nil, fmt.Errorf("%w: unexpected context line in hunk", ErrGitFailed)
				}
				remOld--
				remNew--
			default:
				return nil, fmt.Errorf("%w: unexpected diff line inside hunk: %q", ErrGitFailed, line)
			}
			if remOld == 0 && remNew == 0 {
				inHunk = false
			}
			if err == io.EOF {
				break
			}
			continue
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			curFile = ""
		case strings.HasPrefix(line, "+++ "):
			rawTarget := strings.TrimPrefix(line, "+++ ")
			if rawTarget == "/dev/null" {
				curFile = ""
			} else {
				if strings.HasPrefix(rawTarget, `"`) {
					unq, uerr := strconv.Unquote(rawTarget)
					if uerr != nil {
						curFile = ""
						break
					}
					rawTarget = unq
				} else {
					rawTarget = strings.TrimSuffix(rawTarget, "\t")
				}
				rawTarget = strings.TrimPrefix(rawTarget, "b/")
				if rel, ok := validateRepoRelPath(rawTarget); ok {
					curFile = rel
				} else {
					curFile = ""
				}
			}
		case strings.HasPrefix(line, "@@ "):
			oldCount, newStart, newCount, ok := parseUnifiedHunkHeader(line)
			if !ok {
				return nil, fmt.Errorf("%w: malformed hunk header %q", ErrGitFailed, line)
			}
			if curFile != "" {
				if newCount > 0 {
					out[curFile] = append(out[curFile], LineRange{
						Start: newStart,
						End:   newStart + newCount - 1,
					})
				} else if newStart >= 0 {
					start := newStart
					if start == 0 {
						start = 1
					}
					out[curFile] = append(out[curFile], LineRange{
						Start: start,
						End:   start,
					})
				}
			}
			remOld = oldCount
			remNew = newCount
			inHunk = remOld > 0 || remNew > 0
		}
		if err == io.EOF {
			break
		}
	}
	return out, nil
}

func parseUnifiedHunkHeader(line string) (oldCount, newStart, newCount int, ok bool) {
	if !strings.HasPrefix(line, "@@ ") {
		return 0, 0, 0, false
	}
	rest := line[3:]
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, 0, false
	}
	header := strings.TrimSpace(rest[:endIdx])
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "-") || !strings.HasPrefix(parts[1], "+") {
		return 0, 0, 0, false
	}
	_, oldCount, ok1 := parseHunkRange(parts[0][1:])
	newStart, newCount, ok2 := parseHunkRange(parts[1][1:])
	if !ok1 || !ok2 {
		return 0, 0, 0, false
	}
	return oldCount, newStart, newCount, true
}

func parseHunkRange(spec string) (start, count int, ok bool) {
	if spec == "" {
		return 0, 0, false
	}
	if comma := strings.IndexByte(spec, ','); comma >= 0 {
		s, err1 := strconv.Atoi(spec[:comma])
		c, err2 := strconv.Atoi(spec[comma+1:])
		if err1 != nil || err2 != nil || s < 0 || c < 0 {
			return 0, 0, false
		}
		return s, c, true
	}
	s, err := strconv.Atoi(spec)
	if err != nil || s < 0 {
		return 0, 0, false
	}
	return s, 1, true
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}
