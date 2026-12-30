package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded pkg/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
		t.Fatalf("unexpected manifest/epvp version: %+v", doc)
	}
	if doc["tool"] != ToolName {
		t.Fatalf("expected tool %q, got %v", ToolName, doc["tool"])
	}
	if doc["category"] != "observability" {
		t.Fatalf("expected category observability, got %v", doc["category"])
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaselineAndHardened(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"block_on_new_high_risk_edge":true,"max_files_per_scan":5000,"require_csp_headers":true,"denied_egress_hosts":["*"],"allow_remote_bind":false}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "   ",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "malformed json",
			payload:  `{"protocol_version":"1.0"`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true}}{"extra":1}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "unknown envelope field",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","evil":true,"policy":{"loopback_only":true,"require_csp_headers":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"2.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"oathgate","policy":{"loopback_only":true,"require_csp_headers":true}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "null policy",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":null}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "missing required field",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"disable_csp":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "boolean type confusion",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":"true","require_csp_headers":true}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_files_per_scan float rejection",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":100.5}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_files_per_scan below min",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":0}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_files_per_scan above max",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":999999}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "denied_egress_hosts port rejected",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["127.0.0.1:11434"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "denied_egress_hosts scheme rejected",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["http://127.0.0.1"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "denied_egress_hosts trailing dot wildcard rejected",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["*."]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "denied_egress_hosts bogus ipv6 colons rejected",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":[":::"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "denied_egress_hosts shell injection",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["evil.com;rm -rf /"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "denied_egress_hosts control char",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["evil.com\nfoo"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "duplicate policy key rejected",
			payload:  `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":false,"loopback_only":true,"require_csp_headers":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "case-mismatched envelope key rejected",
			payload:  `{"PROTOCOL_VERSION":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true}}`,
			wantCode: "MALFORMED_JSON",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestEPVP_ErrorMessagesNeverEchoRawPolicyValues(t *testing.T) {
	sentinelSecret := "SENSITIVE_HOST_PATTERN_9911!"
	payload := `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["` + sentinelSecret + `"]}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatalf("expected invalid response")
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), sentinelSecret) {
		t.Fatalf("EPVP error message leaked raw policy value: %s", string(rawResp))
	}

	_, _, err := LoadFromEnvValue(`{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["`+sentinelSecret+`"]}`, true)
	if err == nil || strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("LoadFromEnvValue error leaked raw policy value or succeeded unexpectedly: %v", err)
	}
}

func TestLoadFromEnv_FailClosedAndUnsetDefaults(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active {
		t.Fatalf("unset env should succeed with active=false, got active=%t err=%v", active, err)
	}
	if !pol.LoopbackOnly || !pol.BlockOnNewHighRiskEdge || pol.MaxFilesPerScan != 5000 || !pol.RequireCSPHeaders || pol.AllowRemoteBind {
		t.Fatalf("unexpected default policy: %+v", pol)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty set", raw: "   "},
		{name: "oversized >64KiB", raw: `{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["` + strings.Repeat("A", MaxEnvPolicyBytes) + `"]}`},
		{name: "malformed json", raw: `{"loopback_only":`},
		{name: "unknown key", raw: `{"loopback_only":true,"require_csp_headers":true,"evil":1}`},
		{name: "missing required", raw: `{"max_files_per_scan":100}`},
		{name: "trailing token", raw: `{"loopback_only":true,"require_csp_headers":true}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, active, err := LoadFromEnvValue(tc.raw, true)
			if !active || !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid for %s, got active=%t err=%v", tc.name, active, err)
			}
		})
	}

	validPol, active, err := LoadFromEnvValue(`{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":250,"block_on_new_high_risk_edge":true}`, true)
	if err != nil || !active || validPol.MaxFilesPerScan != 250 || !validPol.BlockOnNewHighRiskEdge {
		t.Fatalf("unexpected valid policy parse result: pol=%+v active=%t err=%v", validPol, active, err)
	}
}

func TestPolicy_CheckEgressHost(t *testing.T) {
	pol := DefaultPolicy()
	if err := pol.CheckEgressHost("http://127.0.0.1:11434"); err != nil {
		t.Fatalf("wildcard denied_egress_hosts should still permit loopback: %v", err)
	}
	if err := pol.CheckEgressHost("https://example.com:443"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied for external host, got %v", err)
	}
	pol.DeniedEgressHosts = []string{"*", "localhost"}
	if err := pol.CheckEgressHost("http://localhost:11434"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied for explicit localhost block, got %v", err)
	}
	pol.DeniedEgressHosts = []string{"127.0.0.1"}
	if err := pol.CheckEgressHost("http://localhost:11434"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied when 127.0.0.1 is blocked and OLLAMA_HOST=localhost, got %v", err)
	}
	pol.DeniedEgressHosts = []string{"::1"}
	if err := pol.CheckEgressHost("http://127.0.0.1:11434"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied when ::1 is blocked and OLLAMA_HOST=127.0.0.1, got %v", err)
	}
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+128)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":1000}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzValidateBytes(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true}}`))
	f.Add([]byte(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":500}}{}`))
	f.Add([]byte(`{"protocol_version":"2.0","tool":"evil","policy":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp := ValidateBytes(data)
		if resp.ProtocolVersion != ProtocolVersion || resp.Tool != ToolName {
			t.Fatalf("unexpected envelope header: %+v", resp)
		}
		if resp.Valid && len(resp.Errors) > 0 {
			t.Fatalf("valid response must not contain errors: %+v", resp)
		}
	})
}

func TestEPVP_KitHardenedInvariants(t *testing.T) {
	secretKey := "SECRET_POLICY_KEY_9982"
	resp := ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"` + secretKey + `":true}}`))
	if resp.Valid || len(resp.Errors) == 0 {
		t.Fatalf("expected invalid response for unknown key, got %+v", resp)
	}
	if resp.Errors[0].Field != "<unknown>" || strings.Contains(resp.Errors[0].Message, secretKey) {
		t.Fatalf("unknown key not redacted properly: %+v", resp.Errors[0])
	}

	resp = ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["example.\u200bcom"]}}`))
	if resp.Valid {
		t.Fatalf("expected Unicode Cf character to be rejected")
	}

	resp = ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"LOOPBACK_ONLY":false,"require_csp_headers":true}}`))
	if resp.Valid {
		t.Fatalf("expected case-folded duplicate key to be rejected")
	}
}

func TestPolicy_CheckEgressHostCanonicalizesIPv6(t *testing.T) {
	pol := DefaultPolicy()
	pol.DeniedEgressHosts = []string{"0:0:0:0:0:0:0:1"}
	if err := pol.CheckEgressHost("http://[::1]:11434"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied when non-canonical ::1 is denied, got %v", err)
	}
	pol.DeniedEgressHosts = []string{"::ffff:7f00:1"}
	if err := pol.CheckEgressHost("http://127.0.0.1:11434"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied when IPv4-mapped loopback is denied, got %v", err)
	}
	pol.DeniedEgressHosts = []string{"localhost."}
	if err := pol.CheckEgressHost("http://localhost:11434"); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected ErrEgressDenied when trailing-dot localhost is denied, got %v", err)
	}
}

func TestValidate_CapsDomainValidationErrors(t *testing.T) {
	items := make([]string, 256)
	for i := range items {
		items[i] = `":::"`
	}
	payload := `{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":[` + strings.Join(items, ",") + `]}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatal("expected invalid response")
	}
	if len(resp.Errors) > 64 {
		t.Fatalf("expected error count capped at 64, got %d", len(resp.Errors))
	}
}
