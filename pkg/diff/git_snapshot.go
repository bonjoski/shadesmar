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

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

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
	configRel, err := resolveSnapshotConfigRel(req.ConfigPath)
	if err != nil {
		return "", warnings, cleanup, err
	}

	bySHA, selWarns, err := selectSnapshotEntries(entries, configRel, maxFileBytes, req)
	warnings = append(warnings, selWarns...)
	if err != nil {
		return "", warnings, cleanup, err
	}
	if len(bySHA) == 0 {
		return "", warnings, cleanup, nil
	}

	batchCeiling := max(maxFileBytes, int64(graph.MaxConfigBytes))
	return gr.writeSnapshotDir(ctx, bySHA, batchCeiling, warnings)
}

func resolveSnapshotConfigRel(configPath string) (string, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", nil
	}
	clean := filepath.ToSlash(filepath.Clean(configPath))
	if valid, ok := validateRepoRelPath(clean); ok {
		return valid, nil
	}
	return "", fmt.Errorf("invalid config path %q", configPath)
}

func selectSnapshotEntries(entries []lsTreeEntry, configRel string, maxFileBytes int64, req extract.Request) (map[string][]lsTreeEntry, []string, error) {
	bySHA := make(map[string][]lsTreeEntry)
	seenFoldPaths := make(map[string]string)
	seenFoldDirs := make(map[string]string)
	var warnings []string
	var totalBytes int64
	selectedCount := 0
	goFiles := 0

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
				return nil, warnings, fmt.Errorf("%w (%d)", extract.ErrMaxFilesExceeded, req.MaxFiles)
			}
			goFiles++
		}
		if selectedCount >= MaxSnapshotFiles {
			warnings = append(warnings, fmt.Sprintf("snapshot: file limit reached (%d); truncating remaining files", MaxSnapshotFiles))
			break
		}
		if totalBytes+ent.Size > MaxSnapshotBytes {
			warnings = append(warnings, fmt.Sprintf("snapshot: total byte limit reached (%d); truncating remaining files", MaxSnapshotBytes))
			break
		}
		recordSnapshotPath(ent.Path, seenFoldPaths, seenFoldDirs)
		totalBytes += ent.Size
		selectedCount++
		bySHA[ent.SHA] = append(bySHA[ent.SHA], ent)
	}
	return bySHA, warnings, nil
}

func (gr *gitRepo) writeSnapshotDir(ctx context.Context, bySHA map[string][]lsTreeEntry, batchCeiling int64, warnings []string) (string, []string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "shadesmar-snap-*")
	if err != nil {
		return "", warnings, func() {}, fmt.Errorf("create snapshot dir: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		cleanup()
		return "", warnings, func() {}, fmt.Errorf("open snapshot root: %w", err)
	}

	uniqueSHAs := make([]string, 0, len(bySHA))
	for sha := range bySHA {
		uniqueSHAs = append(uniqueSHAs, sha)
	}
	slices.Sort(uniqueSHAs)

	if err := gr.fetchAndWriteBlobs(ctx, root, uniqueSHAs, bySHA, batchCeiling); err != nil {
		_ = root.Close()
		cleanup()
		return "", warnings, func() {}, err
	}
	if err := root.Close(); err != nil {
		cleanup()
		return "", warnings, func() {}, fmt.Errorf("close snapshot root: %w", err)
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

	// #nosec G204 -- safeGitArgs constructs fixed git subcommands with --
	cmd := exec.CommandContext(runCtx, "git", safeGitArgs(gr.absRepo, gr.driverOverrides, "cat-file", "--batch")...)
	cmd.Env = safeGitEnv()
	stderr := &boundedWriter{limit: 16 << 10}
	cmd.Stderr = stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("%w: cat-file stdin pipe: %w", ErrGitFailed, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("%w: cat-file stdout pipe: %w", ErrGitFailed, err)
	}
	if startErr := cmd.Start(); startErr != nil {
		return fmt.Errorf("%w: start git cat-file: %w", ErrGitFailed, startErr)
	}

	writeErrCh := make(chan error, 1)
	go func() {
		defer func() { _ = stdin.Close() }()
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
		return fmt.Errorf("%w: write cat-file batch stdin: %w", ErrGitFailed, werr)
	}
	if waitErr := cmd.Wait(); waitErr != nil {
		errMsg := strings.TrimSpace(stderr.buf.String())
		if errMsg != "" {
			return fmt.Errorf("%w: cat-file wait: %w (%s)", ErrGitFailed, waitErr, errMsg)
		}
		return fmt.Errorf("%w: cat-file wait: %w", ErrGitFailed, waitErr)
	}
	return nil
}

func readBatchBlob(reader *bufio.Reader, expectedSHA string, expectedSize, maxFileBytes int64) ([]byte, error) {
	headerLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("%w: read cat-file header for %s: %w", ErrGitFailed, expectedSHA, err)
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
	if _, readErr := io.ReadFull(reader, data); readErr != nil {
		return nil, fmt.Errorf("%w: read blob body %s: %w", ErrGitFailed, expectedSHA, readErr)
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
			return nil, fmt.Errorf("%w: read diff output: %w", ErrGitFailed, err)
		}
		line := strings.TrimSuffix(strings.TrimSuffix(string(rawLine), "\n"), "\r")

		if inHunk {
			if hunkErr := consumeHunkBodyLine(line, &remOld, &remNew); hunkErr != nil {
				return nil, hunkErr
			}
			inHunk = remOld > 0 || remNew > 0
			if err == io.EOF {
				break
			}
			continue
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			curFile = ""
		case strings.HasPrefix(line, "+++ "):
			curFile = parseDiffTargetFile(line)
		case strings.HasPrefix(line, "@@ "):
			oldCount, newStart, newCount, ok := parseUnifiedHunkHeader(line)
			if !ok {
				return nil, fmt.Errorf("%w: malformed hunk header %q", ErrGitFailed, line)
			}
			appendHunkLineRange(out, curFile, newStart, newCount)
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

func consumeHunkBodyLine(line string, remOld, remNew *int) error {
	switch {
	case strings.HasPrefix(line, "\\"):
		// "\ No newline at end of file" does not consume old or new line counts.
	case strings.HasPrefix(line, "+"):
		if *remNew == 0 {
			return fmt.Errorf("%w: unexpected '+' line after new hunk lines exhausted", ErrGitFailed)
		}
		*remNew--
	case strings.HasPrefix(line, "-"):
		if *remOld == 0 {
			return fmt.Errorf("%w: unexpected '-' line after old hunk lines exhausted", ErrGitFailed)
		}
		*remOld--
	case strings.HasPrefix(line, " "):
		if *remOld == 0 || *remNew == 0 {
			return fmt.Errorf("%w: unexpected context line in hunk", ErrGitFailed)
		}
		*remOld--
		*remNew--
	default:
		return fmt.Errorf("%w: unexpected diff line inside hunk: %q", ErrGitFailed, line)
	}
	return nil
}

func parseDiffTargetFile(line string) string {
	rawTarget := strings.TrimPrefix(line, "+++ ")
	if rawTarget == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(rawTarget, `"`) {
		unq, uerr := strconv.Unquote(rawTarget)
		if uerr != nil {
			return ""
		}
		rawTarget = unq
	} else {
		rawTarget = strings.TrimSuffix(rawTarget, "\t")
	}
	rawTarget = strings.TrimPrefix(rawTarget, "b/")
	if rel, ok := validateRepoRelPath(rawTarget); ok {
		return rel
	}
	return ""
}

func appendHunkLineRange(out map[string][]LineRange, curFile string, newStart, newCount int) {
	if curFile == "" {
		return
	}
	if newCount > 0 {
		out[curFile] = append(out[curFile], LineRange{
			Start: newStart,
			End:   newStart + newCount - 1,
		})
		return
	}
	if newStart >= 0 {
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
