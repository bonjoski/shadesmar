package explain

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonjoski/kit/resilience"
	"github.com/bonjoski/kit/safehttp"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type trackingBody struct {
	*bytes.Reader
	closed *atomic.Int32
	once   sync.Once
}

func (b *trackingBody) Close() error {
	b.once.Do(func() {
		b.closed.Add(1)
	})
	return nil
}

func newTrackedResponse(status int, body string, closed *atomic.Int32) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       &trackingBody{Reader: bytes.NewReader([]byte(body)), closed: closed},
	}
}

func TestOllamaRetryTransient429And503Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var bodiesClosed atomic.Int32
		var nonEmptyReqBodies atomic.Int32

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				reqBytes, err := io.ReadAll(r.Body)
				if err == nil && len(reqBytes) > 0 {
					nonEmptyReqBodies.Add(1)
				}
				n := attempts.Add(1)
				switch n {
				case 1:
					return newTrackedResponse(http.StatusTooManyRequests, "rate limited", &bodiesClosed), nil
				case 2:
					return newTrackedResponse(http.StatusServiceUnavailable, "busy", &bodiesClosed), nil
				default:
					return newTrackedResponse(http.StatusOK, `{"model":"gemma4","response":"{\"summary\":\"Handles exec safely.\",\"security_posture\":\"guarded\"}"}`, &bodiesClosed), nil
				}
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderOllama,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		svc.retryCfg.RandFloat64 = func() float64 { return 0.5 }

		start := time.Now()
		exp, err := svc.Explain(context.Background(), Request{
			Graph:  sampleExplainGraph(),
			NodeID: "sink:exec:cmd",
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Explain: %v", err)
		}
		if exp.Status != StatusSynthesized || exp.SecurityPosture != "guarded" {
			t.Fatalf("unexpected explanation: %#v", exp)
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3", got)
		}
		if got := bodiesClosed.Load(); got != 3 {
			t.Fatalf("bodiesClosed = %d, want 3", got)
		}
		if got := nonEmptyReqBodies.Load(); got != 3 {
			t.Fatalf("nonEmptyReqBodies = %d, want 3", got)
		}
		// With BaseDelay=50ms and RandFloat64=0.5 (JitterFull):
		// attempt 1 -> 25ms, attempt 2 -> 50ms => 75ms virtual elapsed time.
		if elapsed != 75*time.Millisecond {
			t.Fatalf("virtual elapsed = %v, want 75ms", elapsed)
		}
	})
}

func TestOllamaRetryContextCancellationSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var bodiesClosed atomic.Int32

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				return newTrackedResponse(http.StatusServiceUnavailable, "busy", &bodiesClosed), nil
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderOllama,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		svc.retryCfg.RandFloat64 = func() float64 { return 0.9 }

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
		defer cancel()

		_, err = svc.Explain(ctx, Request{
			Graph:  sampleExplainGraph(),
			NodeID: "sink:exec:cmd",
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Explain err = %v, want context.DeadlineExceeded", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 before deadline", got)
		}
		if got := bodiesClosed.Load(); got != 1 {
			t.Fatalf("bodiesClosed = %d, want 1", got)
		}
	})
}

func TestOllamaBreakerOpenHalfOpenCloseSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var bodiesClosed atomic.Int32
		var failMode atomic.Bool
		failMode.Store(true)

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				if failMode.Load() {
					return newTrackedResponse(http.StatusServiceUnavailable, "overloaded", &bodiesClosed), nil
				}
				return newTrackedResponse(http.StatusOK, `{"model":"gemma4","response":"{\"summary\":\"Recovered.\",\"security_posture\":\"review\"}"}`, &bodiesClosed), nil
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderAuto,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		svc.retryCfg.RandFloat64 = func() float64 { return 0.5 }

		req := Request{Graph: sampleExplainGraph(), NodeID: "sink:exec:cmd"}

		// FailureThreshold is 3; each Explain exhausts 3 retry attempts = 1 breaker failure.
		for i := range 3 {
			if _, callErr := svc.Explain(context.Background(), req); callErr == nil {
				t.Fatalf("call %d unexpectedly succeeded", i)
			}
		}
		attemptsBeforeOpen := attempts.Load()
		if attemptsBeforeOpen != 9 {
			t.Fatalf("attemptsBeforeOpen = %d, want 9", attemptsBeforeOpen)
		}

		// Circuit is now open: even ProviderAuto must fail closed with ErrCircuitOpen and 0 transport calls.
		_, err = svc.Explain(context.Background(), req)
		if !errors.Is(err, resilience.ErrCircuitOpen) {
			t.Fatalf("open circuit err = %v, want ErrCircuitOpen", err)
		}
		if attempts.Load() != attemptsBeforeOpen {
			t.Fatalf("transport called while circuit open: got %d, want %d", attempts.Load(), attemptsBeforeOpen)
		}

		// Advance virtual clock past ResetTimeout (15s) to transition to half-open.
		time.Sleep(15 * time.Second)
		failMode.Store(false)

		exp, err := svc.Explain(context.Background(), req)
		if err != nil {
			t.Fatalf("half-open probe err = %v", err)
		}
		if exp.Status != StatusSynthesized {
			t.Fatalf("half-open probe status = %q, want %q", exp.Status, StatusSynthesized)
		}

		// Circuit is closed again; subsequent call succeeds normally.
		exp2, err := svc.Explain(context.Background(), req)
		if err != nil || exp2.Status != StatusSynthesized {
			t.Fatalf("post-recovery call failed: exp=%#v err=%v", exp2, err)
		}
		if got := bodiesClosed.Load(); got != attempts.Load() {
			t.Fatalf("bodiesClosed = %d, attempts = %d (leaked body)", got, attempts.Load())
		}
	})
}

func TestOllamaNonTripping4xxAndNoRetry502Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var bodiesClosed atomic.Int32
		var status atomic.Int32

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				return newTrackedResponse(int(status.Load()), "err", &bodiesClosed), nil
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderOllama,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		req := Request{Graph: sampleExplainGraph(), NodeID: "sink:exec:cmd"}

		// 5 consecutive 4xx (non-429) responses must NOT retry and must NOT trip the breaker.
		for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity} {
			status.Store(int32(code))
			before := attempts.Load()
			_, err := svc.Explain(context.Background(), req)
			if err == nil {
				t.Fatalf("expected error for HTTP %d", code)
			}
			if attempts.Load()-before != 1 {
				t.Fatalf("HTTP %d was retried (%d attempts), want 1", code, attempts.Load()-before)
			}
		}

		// 502 Bad Gateway must NOT be retried on non-idempotent POST /api/generate.
		status.Store(http.StatusBadGateway)
		before502 := attempts.Load()
		if _, err := svc.Explain(context.Background(), req); err == nil {
			t.Fatalf("expected error for HTTP 502")
		}
		if attempts.Load()-before502 != 1 {
			t.Fatalf("HTTP 502 was retried (%d attempts), want 1", attempts.Load()-before502)
		}

		// Breaker must still be closed after the 4xx calls (only 1 failure from 502 < FailureThreshold=3).
		if got := svc.breaker.State(); got != resilience.StateClosed {
			t.Fatalf("breaker state = %v, want StateClosed", got)
		}
	})
}

func TestOllamaOversizedAndErrorBodyHandling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var bodiesClosed atomic.Int32
		largeErrBody := strings.Repeat("E", maxErrorBodyReadBytes+2048)

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := attempts.Add(1)
				if n == 1 {
					return newTrackedResponse(http.StatusTooManyRequests, largeErrBody, &bodiesClosed), nil
				}
				return newTrackedResponse(http.StatusOK, strings.Repeat("X", MaxResponseBytes+1024), &bodiesClosed), nil
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderOllama,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		svc.retryCfg.RandFloat64 = func() float64 { return 0.5 }

		_, err = svc.Explain(context.Background(), Request{
			Graph:  sampleExplainGraph(),
			NodeID: "sink:exec:cmd",
		})
		if !errors.Is(err, safehttp.ErrBodyTooLarge) {
			t.Fatalf("Explain err = %v, want wrapped safehttp.ErrBodyTooLarge", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2 (429 retried once, 200 oversized failed)", got)
		}
		if got := bodiesClosed.Load(); got != 2 {
			t.Fatalf("bodiesClosed = %d, want 2", got)
		}
	})
}

func TestOllamaBreakerIgnoresSecurityAndCancelErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mode atomic.Int32 // 0=ErrNonLoopbackOllama, 1=ErrRedirectBlocked, 2=context.Canceled, 3=oversized, 4=500, 5=504
		var bodiesClosed atomic.Int32

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch mode.Load() {
				case 0:
					return nil, ErrNonLoopbackOllama
				case 1:
					return nil, ErrRedirectBlocked
				case 2:
					return nil, context.Canceled
				case 3:
					return newTrackedResponse(http.StatusOK, strings.Repeat("Z", MaxResponseBytes+64), &bodiesClosed), nil
				case 4:
					return newTrackedResponse(http.StatusInternalServerError, "boom", &bodiesClosed), nil
				default:
					return newTrackedResponse(http.StatusGatewayTimeout, "timeout", &bodiesClosed), nil
				}
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderOllama,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		req := Request{Graph: sampleExplainGraph(), NodeID: "sink:exec:cmd"}

		for m := int32(0); m <= 3; m++ {
			mode.Store(m)
			for range 4 {
				if _, callErr := svc.Explain(context.Background(), req); callErr == nil {
					t.Fatalf("mode %d unexpectedly succeeded", m)
				}
				if svc.breaker.State() != resilience.StateClosed {
					t.Fatalf("mode %d tripped breaker (state=%v)", m, svc.breaker.State())
				}
			}
		}

		// HTTP 500 x3 must trip the breaker at FailureThreshold=3.
		mode.Store(4)
		for i := range 3 {
			if _, callErr := svc.Explain(context.Background(), req); callErr == nil {
				t.Fatalf("500 call %d unexpectedly succeeded", i)
			}
		}
		if svc.breaker.State() != resilience.StateOpen {
			t.Fatalf("breaker state after 3x500 = %v, want StateOpen", svc.breaker.State())
		}
		if _, callErr := svc.Explain(context.Background(), req); !errors.Is(callErr, resilience.ErrCircuitOpen) {
			t.Fatalf("open circuit err = %v, want ErrCircuitOpen", callErr)
		}

		// Reset past timeout and verify HTTP 504 x3 also trips the breaker.
		time.Sleep(15 * time.Second)
		mode.Store(5)
		for i := range 3 {
			if _, callErr := svc.Explain(context.Background(), req); callErr == nil {
				t.Fatalf("504 call %d unexpectedly succeeded", i)
			}
		}
		if svc.breaker.State() != resilience.StateOpen {
			t.Fatalf("breaker state after 3x504 = %v, want StateOpen", svc.breaker.State())
		}
	})
}

func TestOllamaRetryBoundedTotalDeadlineSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}),
		}

		svc, err := NewService(Options{
			Provider:   ProviderOllama,
			HTTPClient: client,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}

		start := time.Now()
		_, err = svc.Explain(context.Background(), Request{
			Graph:  sampleExplainGraph(),
			NodeID: "sink:exec:cmd",
		})
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Explain err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed != defaultOllamaCallTimeout {
			t.Fatalf("virtual elapsed = %v, want %v", elapsed, defaultOllamaCallTimeout)
		}
	})
}
