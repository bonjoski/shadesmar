package explain

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func (s *Service) issueTicket(bundle PromptBundle) (string, time.Time, error) {
	var rawID [16]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return "", time.Time{}, fmt.Errorf("generate ticket id: %w", err)
	}
	now := s.nowFunc()
	expiresAt := now.Add(ticketTTL)
	claims := ticketClaims{
		ID:           hex.EncodeToString(rawID[:]),
		NodeID:       bundle.NodeID,
		NodeName:     bundle.NodeName,
		Layer:        bundle.Layer,
		PromptSHA256: bundle.PromptSHA256,
		ExpiresUnix:  expiresAt.Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal ticket claims: %w", err)
	}
	payloadEnc := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := s.signPayload(payloadEnc)
	token := payloadEnc + "." + base64.RawURLEncoding.EncodeToString(sig)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneTicketsLocked(now)
	if len(s.tickets) >= maxActiveTickets {
		var oldestID string
		var oldestExp time.Time
		for id, rec := range s.tickets {
			if oldestID == "" || rec.expiresAt.Before(oldestExp) {
				oldestID = id
				oldestExp = rec.expiresAt
			}
		}
		if oldestID != "" {
			delete(s.tickets, oldestID)
		}
	}
	s.tickets[claims.ID] = ticketRecord{expiresAt: expiresAt}
	return token, expiresAt, nil
}

func (s *Service) pruneTicketsLocked(now time.Time) {
	for id, rec := range s.tickets {
		if now.After(rec.expiresAt) || rec.used {
			delete(s.tickets, id)
		}
	}
}

func (s *Service) signPayload(payloadEnc string) []byte {
	mac := hmac.New(sha256.New, s.hmacKey[:])
	_, _ = mac.Write([]byte(payloadEnc))
	return mac.Sum(nil)
}

// Submit verifies a single-use HMAC-signed ticket issued by Prepare and ingests
// the host-evaluated JSON summary for zero-key MCP explanation synthesis.
func (s *Service) Submit(ctx context.Context, ticket string, rawResponse json.RawMessage) (*Explanation, error) {
	if s == nil {
		return nil, fmt.Errorf("explainer service is nil")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	claims, err := s.consumeTicket(ticket)
	if err != nil {
		return nil, err
	}

	parsed, warn, err := parseEvalResponse(rawResponse)
	if err != nil {
		return nil, err
	}

	var warnings []string
	if warn != "" {
		warnings = append(warnings, warn)
	}

	return &Explanation{
		SchemaVersion:       SchemaVersion,
		Status:              StatusSynthesized,
		Provider:            "mcp-zero-key",
		NodeID:              claims.NodeID,
		NodeName:            claims.NodeName,
		Layer:               claims.Layer,
		PromptSHA256:        claims.PromptSHA256,
		UntrustedFenced:     true,
		Summary:             parsed.Summary,
		SecurityPosture:     parsed.SecurityPosture,
		TrustBoundaryNotes:  parsed.TrustBoundaryNotes,
		RecommendedControls: parsed.RecommendedControls,
		Warnings:            warnings,
	}, nil
}

// ValidatePreparedSubmission verifies a host-evaluated response against a saved
// PrepareBundle across separate CLI invocations.
func ValidatePreparedSubmission(bundle PrepareBundle, rawResponse json.RawMessage) (*Explanation, error) {
	if strings.TrimSpace(bundle.NodeID) == "" || strings.TrimSpace(bundle.PromptSHA256) == "" {
		return nil, fmt.Errorf("prepare bundle missing node_id or prompt_sha256")
	}
	parsed, warn, err := parseEvalResponse(rawResponse)
	if err != nil {
		return nil, err
	}
	var warnings []string
	if warn != "" {
		warnings = append(warnings, warn)
	}
	return &Explanation{
		SchemaVersion:       SchemaVersion,
		Status:              StatusSynthesized,
		Provider:            "mcp-zero-key",
		NodeID:              bundle.NodeID,
		NodeName:            bundle.NodeName,
		Layer:               bundle.Layer,
		PromptSHA256:        bundle.PromptSHA256,
		UntrustedFenced:     true,
		Summary:             parsed.Summary,
		SecurityPosture:     parsed.SecurityPosture,
		TrustBoundaryNotes:  parsed.TrustBoundaryNotes,
		RecommendedControls: parsed.RecommendedControls,
		Warnings:            warnings,
	}, nil
}

func (s *Service) consumeTicket(ticket string) (ticketClaims, error) {
	ticket = strings.TrimSpace(ticket)
	payloadEnc, sigEnc, ok := strings.Cut(ticket, ".")
	if !ok || payloadEnc == "" || sigEnc == "" {
		return ticketClaims{}, fmt.Errorf("invalid explain ticket format")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigEnc)
	if err != nil {
		return ticketClaims{}, fmt.Errorf("invalid explain ticket signature encoding")
	}
	expectedSig := s.signPayload(payloadEnc)
	if !hmac.Equal(sigBytes, expectedSig) {
		return ticketClaims{}, fmt.Errorf("invalid explain ticket signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadEnc)
	if err != nil {
		return ticketClaims{}, fmt.Errorf("invalid explain ticket payload encoding")
	}
	var claims ticketClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return ticketClaims{}, fmt.Errorf("decode explain ticket claims: %w", err)
	}
	if claims.ID == "" || claims.NodeID == "" || claims.PromptSHA256 == "" {
		return ticketClaims{}, fmt.Errorf("incomplete explain ticket claims")
	}

	now := s.nowFunc()
	if now.Unix() > claims.ExpiresUnix {
		return ticketClaims{}, fmt.Errorf("explain ticket expired")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, exists := s.tickets[claims.ID]
	if !exists {
		return ticketClaims{}, fmt.Errorf("unknown or already consumed explain ticket")
	}
	if rec.used {
		return ticketClaims{}, fmt.Errorf("explain ticket already consumed")
	}
	if now.After(rec.expiresAt) {
		delete(s.tickets, claims.ID)
		return ticketClaims{}, fmt.Errorf("explain ticket expired")
	}
	rec.used = true
	s.tickets[claims.ID] = rec
	return claims, nil
}
