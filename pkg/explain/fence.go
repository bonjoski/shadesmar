package explain

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

const (
	// MaxSnippetBytes bounds source code snippets included in explainer prompts.
	MaxSnippetBytes = 8 << 10
	// MaxSnippetLines bounds the number of source lines included in a snippet.
	MaxSnippetLines = 80
	// MaxFieldBytes bounds individual untrusted metadata fields placed inside <untrusted_artifact>.
	MaxFieldBytes = 1024
	// MaxResponseBytes bounds incoming Ollama or MCP evaluation responses.
	MaxResponseBytes = 1 << 20
	// MaxSubmitBytes bounds incoming zero-key MCP submit JSON payloads.
	MaxSubmitBytes = 64 << 10
)

// SanitizeText strips unsafe ASCII control characters (preserving \n and \t),
// normalizes CRLF/CR to LF, and truncates cleanly at a UTF-8 boundary.
func SanitizeText(s string, maxBytes int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	var b strings.Builder
	if maxBytes > 0 {
		b.Grow(min(len(s), maxBytes))
	} else {
		b.Grow(len(s))
	}
	for _, r := range s {
		if r == 0x7f || (r < 0x20 && r != '\n' && r != '\t') {
			continue
		}
		if maxBytes > 0 && b.Len()+utf8.RuneLen(r) > maxBytes {
			b.WriteString("\n...[truncated]")
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// SanitizeUntrusted sanitizes untrusted repository strings and neutralizes any
// XML/tag delimiter characters (<, >, fullwidth ＜, ＞) so untrusted code or
// identifiers cannot break out of <untrusted_artifact>...</untrusted_artifact>.
func SanitizeUntrusted(s string, maxBytes int) string {
	cleaned := SanitizeText(s, maxBytes)
	replacer := strings.NewReplacer(
		"<", "&lt;",
		">", "&gt;",
		"\uFF1C", "&lt;",
		"\uFF1E", "&gt;",
		"\uFE64", "&lt;",
		"\uFE65", "&gt;",
	)
	escaped := replacer.Replace(cleaned)
	if maxBytes > 0 && len(escaped) > maxBytes {
		return truncateUTF8(escaped, maxBytes) + "\n...[truncated]"
	}
	return escaped
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// ReadBoundedSnippet reads a bounded source window around startLine..endLine
// strictly confined within repoPath via os.OpenRoot (refusing symlinks).
func ReadBoundedSnippet(repoPath, relFile string, startLine, endLine int) (string, string) {
	repoPath = strings.TrimSpace(repoPath)
	relFile = strings.TrimSpace(relFile)
	if repoPath == "" || relFile == "" {
		return "", ""
	}
	if strings.ContainsRune(relFile, '\x00') || filepath.IsAbs(relFile) {
		return "", fmt.Sprintf("skipped snippet for invalid relative path %q", relFile)
	}
	cleanRel := filepath.ToSlash(filepath.Clean(relFile))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", fmt.Sprintf("skipped snippet escaping repository root: %q", relFile)
	}

	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		return "", fmt.Sprintf("resolve repo path for snippet: %v", err)
	}
	root, err := os.OpenRoot(absRepo)
	if err != nil {
		return "", fmt.Sprintf("open repository root for snippet: %v", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(cleanRel)
	if err != nil {
		return "", fmt.Sprintf("stat snippet %s: %v", cleanRel, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Sprintf("refused symlink snippet %s", cleanRel)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Sprintf("skipped non-regular file snippet %s", cleanRel)
	}
	if info.Size() > graph.MaxFileBytes {
		return "", fmt.Sprintf("skipped oversized file snippet %s (%d bytes)", cleanRel, info.Size())
	}

	f, err := root.Open(cleanRel)
	if err != nil {
		return "", fmt.Sprintf("open snippet %s: %v", cleanRel, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, graph.MaxFileBytes+1))
	if err != nil {
		return "", fmt.Sprintf("read snippet %s: %v", cleanRel, err)
	}
	if int64(len(raw)) > graph.MaxFileBytes {
		return "", fmt.Sprintf("skipped oversized file snippet %s", cleanRel)
	}

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", ""
	}

	from := 1
	if startLine > 0 {
		from = max(1, startLine-5)
	}
	to := min(len(lines), from+MaxSnippetLines-1)
	if endLine > startLine && endLine+10 < to {
		to = min(len(lines), max(endLine+10, from+25))
	}
	if from > len(lines) {
		return "", ""
	}

	var b strings.Builder
	for ln := from; ln <= to; ln++ {
		lineStr := fmt.Sprintf("%d: %s\n", ln, lines[ln-1])
		if b.Len()+len(lineStr) > MaxSnippetBytes {
			b.WriteString("...[snippet truncated]\n")
			break
		}
		b.WriteString(lineStr)
	}
	return strings.TrimRight(b.String(), "\n"), ""
}
