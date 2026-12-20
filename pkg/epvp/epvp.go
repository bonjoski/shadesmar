// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_SHADESMAR
// startup enforcement for Shadesmar.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Shadesmar tool identifier.
	ToolName = "shadesmar"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_SHADESMAR"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_SHADESMAR at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB (matching RFC-2026-12-19-101 §4.2).
	MaxRequestBytes = MaxEnvPolicyBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = 512
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_SHADESMAR fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_SHADESMAR policy")

// ErrEgressDenied is returned when a target host violates denied_egress_hosts or loopback_only.
var ErrEgressDenied = errors.New("epvp: egress target denied by BONJOSKI_POLICY_SHADESMAR")

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the EPVP 1.0 validation response envelope.
type Response struct {
	ProtocolVersion string            `json:"protocol_version"`
	Tool            string            `json:"tool"`
	Valid           bool              `json:"valid"`
	Errors          []ValidationError `json:"errors,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

// Policy represents the effective runtime policy for Shadesmar.
type Policy struct {
	LoopbackOnly           bool     `json:"loopback_only"`
	BlockOnNewHighRiskEdge bool     `json:"block_on_new_high_risk_edge"`
	MaxFilesPerScan        int      `json:"max_files_per_scan"`
	RequireCSPHeaders      bool     `json:"require_csp_headers"`
	DeniedEgressHosts      []string `json:"denied_egress_hosts"`
	AllowRemoteBind        bool     `json:"allow_remote_bind"`
}

// DefaultPolicy returns Shadesmar's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		LoopbackOnly:           true,
		BlockOnNewHighRiskEdge: true,
		MaxFilesPerScan:        5000,
		RequireCSPHeaders:      true,
		DeniedEgressHosts:      []string{"*"},
		AllowRemoteBind:        false,
	}
}

type itemSchema struct {
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	Enum    []any  `json:"enum"`
	re      *regexp.Regexp
}

type propSchema struct {
	Type      string      `json:"type"`
	Enum      []any       `json:"enum"`
	Minimum   *float64    `json:"minimum"`
	Maximum   *float64    `json:"maximum"`
	MinLength *int        `json:"minLength"`
	MaxLength *int        `json:"maxLength"`
	Pattern   string      `json:"pattern"`
	Items     *itemSchema `json:"items"`
	re        *regexp.Regexp
}

type manifestSchema struct {
	Tool   string `json:"tool"`
	Schema struct {
		Required             []string              `json:"required"`
		AdditionalProperties *bool                 `json:"additionalProperties"`
		Properties           map[string]propSchema `json:"properties"`
	} `json:"schema"`
}

var (
	schemaOnce sync.Once
	parsedSpec manifestSchema
)

func loadSchema() *manifestSchema {
	schemaOnce.Do(func() {
		if err := json.Unmarshal(embeddedManifest, &parsedSpec); err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		for k, p := range parsedSpec.Schema.Properties {
			if p.Pattern != "" {
				p.re = regexp.MustCompile(p.Pattern)
			}
			if p.Items != nil && p.Items.Pattern != "" {
				p.Items.re = regexp.MustCompile(p.Items.Pattern)
			}
			parsedSpec.Schema.Properties[k] = p
		}
	})
	return &parsedSpec
}

// ManifestBytes returns a copy of Shadesmar's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_SHADESMAR if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	if len(raw) > MaxEnvPolicyBytes {
		return Policy{}, true, fmt.Errorf("%w: %s exceeds %d byte cap", ErrPolicyInvalid, PolicyEnvVar, MaxEnvPolicyBytes)
	}
	if strings.TrimSpace(raw) == "" {
		return Policy{}, true, fmt.Errorf("%w: %s is set but empty", ErrPolicyInvalid, PolicyEnvVar)
	}

	errs, _ := ValidatePolicyBlock([]byte(raw))
	if len(errs) > 0 {
		return Policy{}, true, fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, errs[0].Field, errs[0].Code, errs[0].Message)
	}

	pol := DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return Policy{}, true, fmt.Errorf("%w: failed to decode policy object", ErrPolicyInvalid)
	}
	return pol, true, nil
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
}

// CheckEgressHost verifies an explain/Ollama endpoint against LoopbackOnly and DeniedEgressHosts.
func (p Policy) CheckEgressHost(rawURL string) error {
	host := "127.0.0.1"
	trimmed := strings.TrimSpace(rawURL)
	if trimmed != "" {
		cand := trimmed
		if !strings.Contains(cand, "://") {
			cand = "http://" + cand
		}
		u, err := url.Parse(cand)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("%w: invalid egress host", ErrEgressDenied)
		}
		host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	}

	isLoopback := isLoopbackHost(host)
	if p.LoopbackOnly && !isLoopback {
		return fmt.Errorf("%w: non-loopback target blocked by loopback_only=true", ErrEgressDenied)
	}

	for _, pat := range p.DeniedEgressHosts {
		norm := strings.ToLower(strings.TrimSpace(pat))
		if norm == "" {
			continue
		}
		if norm == "*" {
			if !isLoopback {
				return fmt.Errorf("%w: external host blocked by wildcard denied_egress_hosts", ErrEgressDenied)
			}
			continue
		}
		if norm == host || (isLoopback && isLoopbackHost(norm)) {
			return fmt.Errorf("%w: host blocked by denied_egress_hosts", ErrEgressDenied)
		}
		if strings.HasPrefix(norm, "*.") && strings.HasSuffix(host, norm[1:]) && len(host) > len(norm)-1 {
			return fmt.Errorf("%w: subdomain blocked by denied_egress_hosts", ErrEgressDenied)
		}
	}
	return nil
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Shadesmar policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	req, envErr := decodeEnvelope(raw)
	if envErr != nil {
		resp.Errors = []ValidationError{*envErr}
		return resp
	}
	resp.Errors = append(resp.Errors, validateHeader(req)...)
	if len(bytes.TrimSpace(req.Policy)) == 0 || bytes.Equal(bytes.TrimSpace(req.Policy), []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "REQUIRED_FIELD", Message: "policy object is required"})
		return resp
	}
	if len(bytes.TrimSpace(req.Policy)) > MaxEnvPolicyBytes {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)})
		return resp
	}
	policyErrs, warnings := ValidatePolicyBlock(req.Policy)
	resp.Errors = append(resp.Errors, policyErrs...)
	resp.Warnings = append(resp.Warnings, warnings...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

func decodeEnvelope(raw []byte) (Request, *ValidationError) {
	if len(raw) > MaxRequestBytes {
		return Request{}, &ValidationError{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "duplicate or malformed JSON keys in EPVP request"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Request{}, &ValidationError{Field: "$", Code: "TRAILING_DATA", Message: "unexpected trailing data after EPVP request"}
	}
	if err := validateExactEnvelopeKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "EPVP envelope keys must match canonical lowercase names"}
	}
	return req, nil
}

func validateHeader(req Request) []ValidationError {
	var errs []ValidationError
	if req.ProtocolVersion != ProtocolVersion {
		errs = append(errs, ValidationError{Field: "protocol_version", Code: "UNSUPPORTED_PROTOCOL", Message: fmt.Sprintf("expected protocol_version %q", ProtocolVersion)})
	}
	if req.Tool != ToolName {
		errs = append(errs, ValidationError{Field: "tool", Code: "TOOL_MISMATCH", Message: fmt.Sprintf("expected tool %q", ToolName)})
	}
	return errs
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	obj, decErr := decodePolicyObject(rawPolicy)
	if decErr != nil {
		return []ValidationError{*decErr}, nil
	}
	spec := loadSchema()
	var errs []ValidationError
	var warnings []string

	errs = append(errs, checkUnknownAndRequired(spec, obj)...)
	for _, k := range sortedKeys(obj) {
		prop, known := spec.Schema.Properties[k]
		if !known {
			continue
		}
		propErrs := validateProperty(k, prop, obj[k])
		errs = append(errs, propErrs...)
		if len(propErrs) == 0 && k == "denied_egress_hosts" {
			errs = append(errs, validateDeniedEgressHosts(obj[k])...)
		}
		if len(propErrs) == 0 {
			if w := checkPolicyWarnings(k, obj[k]); w != "" {
				warnings = append(warnings, w)
			}
		}
	}
	return errs, warnings
}

func validateDeniedEgressHosts(val any) []ValidationError {
	arr, ok := val.([]any)
	if !ok {
		return nil
	}
	var errs []ValidationError
	for i, elem := range arr {
		s, ok := elem.(string)
		if !ok {
			continue
		}
		if strings.Contains(s, ":") {
			if _, err := netip.ParseAddr(s); err != nil {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("denied_egress_hosts[%d]", i),
					Code:    "INVALID_VALUE",
					Message: fmt.Sprintf("denied_egress_hosts[%d] is not a valid host, wildcard, or IP literal", i),
				})
			}
		}
	}
	return errs
}

func checkPolicyWarnings(field string, val any) string {
	b, ok := val.(bool)
	if !ok {
		return ""
	}
	switch field {
	case "loopback_only":
		if !b {
			return "loopback_only=false weakens local loopback pinning"
		}
	case "require_csp_headers":
		if !b {
			return "require_csp_headers=false weakens explorer HTTP security headers"
		}
	case "block_on_new_high_risk_edge":
		if !b {
			return "block_on_new_high_risk_edge=false disables automatic trust-boundary regression blocking"
		}
	case "allow_remote_bind":
		if b {
			return "allow_remote_bind=true conflicts with loopback_only=true and will fail closed at runtime"
		}
	}
	return ""
}

func decodePolicyObject(raw []byte) (map[string]any, *ValidationError) {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, &ValidationError{Field: "policy", Code: "MALFORMED_JSON", Message: "duplicate or malformed JSON keys in policy object"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, &ValidationError{Field: "policy", Code: "INVALID_TYPE", Message: "policy must be a JSON object"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &ValidationError{Field: "policy", Code: "TRAILING_DATA", Message: "unexpected trailing data in policy object"}
	}
	return obj, nil
}

func validateExactEnvelopeKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	for k := range top {
		if k != "protocol_version" && k != "tool" && k != "policy" {
			return fmt.Errorf("non-canonical envelope key")
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkDuplicateTokens(dec)
}

func checkDuplicateTokens(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("expected object key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate key")
			}
			seen[k] = struct{}{}
			if err := checkDuplicateTokens(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return fmt.Errorf("expected closing brace")
		}
	case '[':
		for dec.More() {
			if err := checkDuplicateTokens(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return fmt.Errorf("expected closing bracket")
		}
	}
	return nil
}

func checkUnknownAndRequired(spec *manifestSchema, obj map[string]any) []ValidationError {
	var errs []ValidationError
	denyAdditional := spec.Schema.AdditionalProperties == nil || !*spec.Schema.AdditionalProperties
	if denyAdditional {
		for _, k := range sortedKeys(obj) {
			if _, ok := spec.Schema.Properties[k]; !ok {
				errs = append(errs, ValidationError{Field: "policy", Code: "UNKNOWN_FIELD", Message: "unknown policy field rejected (additionalProperties=false)"})
			}
		}
	}
	for _, reqField := range spec.Schema.Required {
		if _, ok := obj[reqField]; !ok {
			errs = append(errs, ValidationError{Field: reqField, Code: "REQUIRED_FIELD", Message: fmt.Sprintf("%s is required", reqField)})
		}
	}
	return errs
}

func validateProperty(field string, prop propSchema, val any) []ValidationError {
	switch prop.Type {
	case "string":
		return validateString(field, prop, val)
	case "boolean":
		if _, ok := val.(bool); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a boolean"}}
		}
	case "integer":
		return validateInt(field, prop, val)
	case "number":
		return validateNumber(field, prop, val)
	case "array":
		return validateArray(field, prop, val)
	case "object":
		if _, ok := val.(map[string]any); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an object"}}
		}
	}
	return nil
}

func validateString(field string, prop propSchema, val any) []ValidationError {
	s, ok := val.(string)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}}
	}
	if len(s) > MaxStringLen || hasControlChars(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " contains control chars or exceeds max length"}}
	}
	if prop.MinLength != nil && len(s) < *prop.MinLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " shorter than minLength"}}
	}
	if prop.MaxLength != nil && len(s) > *prop.MaxLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " exceeds maxLength"}}
	}
	if prop.re != nil && !prop.re.MatchString(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern validation"}}
	}
	if len(prop.Enum) > 0 && !inEnum(prop.Enum, s) {
		return []ValidationError{{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}}
	}
	return nil
}

func validateInt(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok || strings.ContainsAny(num.String(), ".eE") {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}}
	}
	n, err := num.Int64()
	if err != nil || n == math.MinInt64 {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a valid integer"}}
	}
	f := float64(n)
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateNumber(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a number"}}
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be finite"}}
	}
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateArray(field string, prop propSchema, val any) []ValidationError {
	arr, ok := val.([]any)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an array"}}
	}
	if len(arr) > MaxArrayItems {
		return []ValidationError{{Field: field, Code: "LIMIT_EXCEEDED", Message: field + " exceeds maximum item count"}}
	}
	if prop.Items == nil {
		return nil
	}
	var errs []ValidationError
	for i, elem := range arr {
		if e := validateArrayItem(fmt.Sprintf("%s[%d]", field, i), prop.Items, elem); e != nil {
			errs = append(errs, *e)
		}
	}
	return errs
}

func validateArrayItem(field string, item *itemSchema, elem any) *ValidationError {
	switch item.Type {
	case "string":
		s, ok := elem.(string)
		if !ok {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}
		}
		if len(s) > MaxStringLen || hasControlChars(s) {
			return &ValidationError{Field: field, Code: "INVALID_VALUE", Message: field + " contains control chars or exceeds max length"}
		}
		if item.re != nil && !item.re.MatchString(s) {
			return &ValidationError{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern validation"}
		}
		if len(item.Enum) > 0 && !inEnum(item.Enum, s) {
			return &ValidationError{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}
		}
	case "integer":
		num, ok := elem.(json.Number)
		if !ok || strings.ContainsAny(num.String(), ".eE") {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}
		}
		if _, err := num.Int64(); err != nil {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " invalid integer"}
		}
	case "number":
		num, ok := elem.(json.Number)
		if !ok {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be a number"}
		}
		if f, err := num.Float64(); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be finite"}
		}
	case "boolean":
		if _, ok := elem.(bool); !ok {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be a boolean"}
		}
	}
	return nil
}

func inEnum(enum []any, target string) bool {
	for _, e := range enum {
		if s, ok := e.(string); ok && s == target {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
