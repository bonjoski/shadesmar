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
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Shadesmar tool identifier.
	ToolName = "shadesmar"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_SHADESMAR"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_SHADESMAR at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB (matching RFC-2026-12-19-101 §4.2).
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_SHADESMAR fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_SHADESMAR policy")

// ErrEgressDenied is returned when a target host violates denied_egress_hosts or loopback_only.
var ErrEgressDenied = errors.New("epvp: egress target denied by BONJOSKI_POLICY_SHADESMAR")

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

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

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func getValidator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Shadesmar's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return getValidator().ManifestBytes()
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
	pol := DefaultPolicy()
	active, err := getValidator().LoadEnvValueInto(raw, isSet, &pol)
	if err != nil {
		return Policy{}, active, wrapPolicyInvalid(err)
	}
	if active {
		if extraErrs := validateDeniedEgressHostsFromPolicy(pol.DeniedEgressHosts); len(extraErrs) > 0 {
			return Policy{}, true, fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, extraErrs[0].Field, extraErrs[0].Code, extraErrs[0].Message)
		}
	}
	return pol, active, nil
}

func wrapPolicyInvalid(err error) error {
	if pe, ok := errors.AsType[*kitepvp.PolicyError](err); ok {
		return fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, pe.Field, pe.Code, pe.Message)
	}
	return fmt.Errorf("%w: %s", ErrPolicyInvalid, err.Error())
}

func canonicalHostOrIP(s string) string {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if ip, err := netip.ParseAddr(norm); err == nil {
		return ip.Unmap().String()
	}
	return norm
}

func isLoopbackHost(host string) bool {
	norm := canonicalHostOrIP(host)
	return norm == "127.0.0.1" || norm == "::1" || norm == "localhost"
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
		host = canonicalHostOrIP(u.Hostname())
	}

	isLoopback := isLoopbackHost(host)
	if p.LoopbackOnly && !isLoopback {
		return fmt.Errorf("%w: non-loopback target blocked by loopback_only=true", ErrEgressDenied)
	}

	for _, pat := range p.DeniedEgressHosts {
		norm := canonicalHostOrIP(pat)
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
	if r == nil {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}}
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}}
	}
	if len(raw) > MaxRequestBytes {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}}
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := getValidator().ValidateBytes(raw)
	if !hasStructuralError(resp.Errors) {
		var req Request
		if err := json.Unmarshal(raw, &req); err == nil && len(req.Policy) > 0 && string(bytes.TrimSpace(req.Policy)) != "null" {
			extraErrs := validateDeniedEgressHostsRaw(req.Policy, resp.Errors)
			if len(extraErrs) > 0 {
				resp.Errors = append(resp.Errors, extraErrs...)
				resp.Valid = false
			}
			if len(resp.Errors) > kitepvp.MaxValidationErrors {
				resp.Errors = resp.Errors[:kitepvp.MaxValidationErrors]
			}
			resp.Warnings = appendDomainWarnings(resp.Warnings, req.Policy, resp.Errors)
		}
	}
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := getValidator().ValidatePolicyBlock(rawPolicy)
	if !hasStructuralError(errs) {
		errs = append(errs, validateDeniedEgressHostsRaw(rawPolicy, errs)...)
		if len(errs) > kitepvp.MaxValidationErrors {
			errs = errs[:kitepvp.MaxValidationErrors]
		}
		warnings = appendDomainWarnings(warnings, rawPolicy, errs)
	}
	return errs, warnings
}

func hasStructuralError(errs []ValidationError) bool {
	for _, e := range errs {
		switch e.Code {
		case "MALFORMED_JSON", "TRAILING_DATA", "PAYLOAD_TOO_LARGE", "EMPTY_INPUT", "READ_ERROR":
			return true
		}
	}
	return false
}

func validateDeniedEgressHostsRaw(rawPolicy []byte, existingErrs []ValidationError) []ValidationError {
	for _, e := range existingErrs {
		if e.Field == "denied_egress_hosts" || strings.HasPrefix(e.Field, "denied_egress_hosts[") || e.Field == "policy" {
			return nil
		}
	}
	var obj struct {
		DeniedEgressHosts []string `json:"denied_egress_hosts"`
	}
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return nil
	}
	return validateDeniedEgressHostsFromPolicy(obj.DeniedEgressHosts)
}

func validateDeniedEgressHostsFromPolicy(hosts []string) []ValidationError {
	var errs []ValidationError
	for i, s := range hosts {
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

func appendDomainWarnings(warnings []string, rawPolicy []byte, errs []ValidationError) []string {
	var obj map[string]any
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return warnings
	}
	errFields := make(map[string]struct{}, len(errs))
	for _, e := range errs {
		errFields[e.Field] = struct{}{}
	}
	checkBool := func(field string, want bool, msg string) {
		if _, bad := errFields[field]; bad {
			return
		}
		if b, ok := obj[field].(bool); ok && b == want {
			warnings = append(warnings, msg)
		}
	}
	checkBool("loopback_only", false, "loopback_only=false weakens local loopback pinning")
	checkBool("require_csp_headers", false, "require_csp_headers=false weakens explorer HTTP security headers")
	checkBool("block_on_new_high_risk_edge", false, "block_on_new_high_risk_edge=false disables automatic trust-boundary regression blocking")
	checkBool("allow_remote_bind", true, "allow_remote_bind=true conflicts with loopback_only=true and will fail closed at runtime")
	return warnings
}
