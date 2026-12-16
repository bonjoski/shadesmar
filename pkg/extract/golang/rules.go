package golang

import (
	"slices"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

var noisePackages = map[string]bool{
	"bytes":           true,
	"context":         true,
	"encoding/json":   true,
	"errors":          true,
	"fmt":             true,
	"io":              true,
	"log":             true,
	"log/slog":        true,
	"maps":            true,
	"math":            true,
	"path":            true,
	"path/filepath":   true,
	"reflect":         true,
	"slices":          true,
	"sort":            true,
	"strconv":         true,
	"strings":         true,
	"sync":            true,
	"sync/atomic":     true,
	"time":            true,
	"unicode":         true,
	"unicode/utf8":    true,
}

func isNoisePackage(pkgPath string) bool {
	return noisePackages[pkgPath]
}

func isHTTPVerbMethod(sel string) (verb string, isRouteMethod bool) {
	switch sel {
	case "Get", "GET":
		return "GET", true
	case "Post", "POST":
		return "POST", true
	case "Put", "PUT":
		return "PUT", true
	case "Delete", "DELETE":
		return "DELETE", true
	case "Patch", "PATCH":
		return "PATCH", true
	case "Head", "HEAD":
		return "HEAD", true
	case "Options", "OPTIONS":
		return "OPTIONS", true
	case "Any", "ANY":
		return "ANY", true
	case "Handle", "HandleFunc", "Method":
		return "HANDLE", true
	default:
		return "", false
	}
}

func matchRulePattern(pattern, target string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	t := strings.ToLower(strings.TrimSpace(target))
	if p == "" || t == "" {
		return false
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(t, strings.TrimSuffix(p, "*"))
	}
	return t == p || strings.Contains(t, p)
}

func classifyControl(symbol string, cfg Config) []string {
	var badges []string
	lower := strings.ToLower(symbol)
	base := lower
	if idx := strings.LastIndex(lower, "."); idx >= 0 {
		base = lower[idx+1:]
	}

	if strings.Contains(lower, "jwt") || strings.Contains(lower, "checkbearer") || strings.Contains(lower, "bearerauth") {
		badges = append(badges, "auth_jwt")
	}
	if strings.Contains(lower, "rbac") ||
		strings.Contains(lower, "requireadmin") ||
		strings.Contains(lower, "requirerole") ||
		strings.Contains(lower, "requireauth") ||
		strings.Contains(lower, "withauth") ||
		strings.Contains(lower, "authn") ||
		strings.Contains(lower, "authz") ||
		strings.Contains(lower, "authmiddleware") ||
		strings.Contains(lower, "securitymiddleware") ||
		strings.HasPrefix(base, "authorize") {
		badges = append(badges, "auth_rbac")
	}

	if strings.Contains(lower, "validate") ||
		strings.Contains(lower, "sanitize") ||
		strings.Contains(lower, "allowlist") ||
		strings.Contains(lower, "shouldblock") ||
		strings.HasPrefix(base, "issafe") ||
		strings.HasPrefix(base, "verify") {
		badges = append(badges, "input_validation")
	}
	if strings.Contains(lower, "ratelimit") || strings.Contains(lower, "rate_limit") || strings.Contains(lower, "throttle") {
		badges = append(badges, "rate_limit")
	}
	if strings.Contains(lower, "openroot") || strings.Contains(lower, "os.root") {
		badges = append(badges, "open_root")
	}

	for _, rule := range cfg.Controls {
		if matchRulePattern(rule.Match, symbol) {
			badges = append(badges, rule.Badge)
		}
	}

	if len(badges) == 0 {
		return nil
	}
	slices.Sort(badges)
	return slices.Compact(badges)
}

var benignExactEnvVars = map[string]bool{
	"HOME":            true,
	"USER":            true,
	"LOGNAME":         true,
	"PATH":            true,
	"PWD":             true,
	"SHELL":           true,
	"TERM":            true,
	"LANG":            true,
	"LC_ALL":          true,
	"TZ":              true,
	"TMPDIR":          true,
	"TEMP":            true,
	"TMP":             true,
	"CI":              true,
	"NO_COLOR":        true,
	"COLORTERM":       true,
	"FORCE_COLOR":     true,
	"DEBUG":           true,
	"VERBOSE":         true,
	"LOG_LEVEL":       true,
	"PORT":            true,
	"HOST":            true,
	"ADDR":            true,
	"BIND":            true,
	"ENV":             true,
	"GO_ENV":          true,
	"APP_ENV":         true,
	"XDG_CONFIG_HOME": true,
	"XDG_DATA_HOME":   true,
	"XDG_CACHE_HOME":  true,
	"XDG_STATE_HOME":  true,
	"XDG_RUNTIME_DIR": true,
}

var sensitiveEnvSubstrings = []string{
	"SECRET", "TOKEN", "KEY", "PASS", "PASSWD", "_PWD",
	"CRED", "AUTH", "COOKIE", "SESSION", "PRIVATE", "SIGNING",
	"CERT", "JWT", "BEARER", "OAUTH", "API_", "_API",
	"DSN", "CONN_STR", "DATABASE_URL", "REDIS_URL",
	"AWS_", "GCP_", "AZURE_", "GITHUB_", "OPENAI_",
	"ANTHROPIC_", "GEMINI_", "STRIPE_", "VAULT_",
}

var benignEnvSuffixes = []string{
	"_PATH", "_DIR", "_FILE", "_IDENTITY", "_FORMAT", "_LEVEL",
	"_TIMEOUT", "_ADDR", "_HOST", "_PORT", "_MODE", "_DEBUG",
	"_VERBOSE", "_COLOR", "_LOCALE", "_TZ",
}

func isSecretEnvVar(name string, isLiteral bool) bool {
	if !isLiteral {
		return true
	}
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return true
	}
	if benignExactEnvVars[upper] {
		return false
	}
	for _, indicator := range sensitiveEnvSubstrings {
		if strings.Contains(upper, indicator) {
			return true
		}
	}
	for _, suffix := range benignEnvSuffixes {
		if strings.HasSuffix(upper, suffix) {
			return false
		}
	}
	return true
}

func classifySink(pkgPath, recvType, sel, firstLit string, hasFirstLit bool, cfg Config) (graph.SinkClass, []string, bool) {
	fullTarget := sel
	if pkgPath != "" {
		fullTarget = pkgPath + "." + sel
	}
	if recvType != "" {
		fullTarget = recvType + "." + sel
	}

	// 1. Custom .shadesmar.yaml sink rules take precedence.
	for _, rule := range cfg.Sinks {
		if matchRulePattern(rule.Match, fullTarget) || matchRulePattern(rule.Match, sel) {
			return rule.SinkClass, nil, true
		}
	}

	// 2. Exec / Shell sinks.
	if recvType == "" && pkgPath == "os/exec" && (sel == "Command" || sel == "CommandContext") {
		return graph.SinkExec, nil, true
	}
	if recvType == "" && pkgPath == "syscall" && (sel == "Exec" || sel == "ForkExec") {
		return graph.SinkExec, nil, true
	}

	// 3. Secrets / Env sinks.
	if recvType == "" && pkgPath == "os" {
		if sel == "Environ" {
			return graph.SinkSecret, nil, true
		}
		if (sel == "Getenv" || sel == "LookupEnv") && isSecretEnvVar(firstLit, hasFirstLit) {
			return graph.SinkSecret, nil, true
		}
	}

	// 4. Filesystem sinks (auto-tagging *os.Root calls with open_root).
	if recvType == "os.Root" || recvType == "*os.Root" || recvType == "*Root" || recvType == "Root" {
		switch sel {
		case "Open", "OpenFile", "Create", "Remove", "RemoveAll", "Mkdir", "MkdirAll", "Rename", "Stat", "Lstat":
			return graph.SinkFS, []string{"open_root"}, true
		}
	}
	if recvType == "" && pkgPath == "os" {
		switch sel {
		case "Open", "OpenFile", "ReadFile", "WriteFile", "Create", "CreateTemp", "Remove", "RemoveAll", "Rename", "Mkdir", "MkdirAll":
			return graph.SinkFS, nil, true
		}
	}
	if recvType == "" && pkgPath == "io/ioutil" && (sel == "ReadFile" || sel == "WriteFile") {
		return graph.SinkFS, nil, true
	}

	// 5. Outbound HTTP / SSRF sinks.
	if recvType == "" && pkgPath == "net/http" && (sel == "Get" || sel == "Post" || sel == "PostForm" || sel == "Head" || sel == "NewRequest" || sel == "NewRequestWithContext") {
		return graph.SinkSSRF, nil, true
	}
	if strings.Contains(recvType, "http.Client") && (sel == "Do" || sel == "Get" || sel == "Post" || sel == "PostForm" || sel == "Head") {
		return graph.SinkSSRF, nil, true
	}
	if recvType == "" && pkgPath == "net" && (sel == "Dial" || sel == "DialTimeout") {
		return graph.SinkSSRF, nil, true
	}
	if strings.Contains(recvType, "net.Dialer") && (sel == "Dial" || sel == "DialContext") {
		return graph.SinkSSRF, nil, true
	}

	// 6. Crypto / TLS sinks.
	if recvType == "" && pkgPath == "crypto/tls" && (sel == "Dial" || sel == "DialWithDialer" || sel == "Client" || sel == "Server" || sel == "Listen") {
		return graph.SinkTLS, nil, true
	}
	if strings.Contains(recvType, "tls.Dialer") && (sel == "Dial" || sel == "DialContext") {
		return graph.SinkTLS, nil, true
	}

	// 7. SQL / ORM / KV sinks.
	if isSQLPackageOrReceiver(pkgPath, recvType) {
		switch sel {
		case "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext",
			"SendBatch", "Raw", "Find", "First", "Create", "Save", "Delete", "Where", "Do", "Get", "Set", "Del":
			return graph.SinkSQL, nil, true
		}
	}

	return "", nil, false
}

// classifySinkMetadata annotates unbounded subprocess/socket sinks with missing-context/timeout flags.
func classifySinkMetadata(pkgPath, recvType, sel string) map[string]string {
	if recvType == "" && pkgPath == "os/exec" && sel == "Command" {
		return map[string]string{"missing_context": "true"}
	}
	if recvType == "" && pkgPath == "net" && sel == "Dial" {
		return map[string]string{
			"missing_context": "true",
			"missing_timeout": "true",
		}
	}
	if strings.Contains(recvType, "net.Dialer") && sel == "Dial" {
		return map[string]string{"missing_context": "true"}
	}
	return nil
}

func isSQLPackageOrReceiver(pkgPath, recvType string) bool {
	targets := []string{
		"database/sql",
		"github.com/jackc/pgx",
		"gorm.io/gorm",
		"github.com/redis/go-redis",
		"github.com/go-redis/redis",
	}
	for _, t := range targets {
		if strings.HasPrefix(pkgPath, t) || strings.Contains(recvType, t) {
			return true
		}
	}
	// Heuristic for common typed DB handles when external modules aren't resolved.
	lowerRecv := strings.ToLower(recvType)
	return strings.HasSuffix(lowerRecv, ".db") ||
		strings.HasSuffix(lowerRecv, ".tx") ||
		strings.HasSuffix(lowerRecv, ".conn") ||
		strings.HasSuffix(lowerRecv, ".pool") ||
		strings.Contains(lowerRecv, "sql.") ||
		strings.Contains(lowerRecv, "gorm.") ||
		strings.Contains(lowerRecv, "pgx") ||
		strings.Contains(lowerRecv, "redis")
}
