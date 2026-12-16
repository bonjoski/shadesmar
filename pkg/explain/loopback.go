package explain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const DefaultOllamaHost = "http://127.0.0.1:11434"

var (
	// ErrNonLoopbackOllama indicates OLLAMA_HOST failed strict loopback validation.
	ErrNonLoopbackOllama = errors.New("non-loopback OLLAMA_HOST blocked")
	// ErrRedirectBlocked indicates an HTTP redirect was refused by the loopback client.
	ErrRedirectBlocked = errors.New("HTTP redirect blocked on loopback client")
)

// ValidateOllamaHost pins OLLAMA_HOST strictly to loopback (127.0.0.1, ::1, or localhost).
// When raw is empty, it returns DefaultOllamaHost (http://127.0.0.1:11434).
func ValidateOllamaHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultOllamaHost, nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n@\\") {
		return "", fmt.Errorf("%w: rejected OLLAMA_HOST %q: disallowed characters or userinfo", ErrNonLoopbackOllama, raw)
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: invalid OLLAMA_HOST %q: %v", ErrNonLoopbackOllama, raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%w: unsupported OLLAMA_HOST scheme %q", ErrNonLoopbackOllama, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%w: rejected OLLAMA_HOST %q: must be bare scheme://loopback[:port]", ErrNonLoopbackOllama, raw)
	}

	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return "", fmt.Errorf("%w: %q is not permitted (only 127.0.0.1, ::1, and localhost)", ErrNonLoopbackOllama, host)
	}

	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("%w: invalid OLLAMA_HOST port %q", ErrNonLoopbackOllama, portStr)
		}
	}

	u.Path = ""
	return u.String(), nil
}

// NewLoopbackHTTPClient returns an HTTP client that bypasses environment proxies,
// refuses redirects, and verifies pre-dial that every resolved IP is strictly 127.0.0.1 or ::1.
func NewLoopbackHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid dial target %q: %v", ErrNonLoopbackOllama, addr, err)
			}
			if ip := net.ParseIP(host); ip != nil {
				if !isStrictLoopbackIP(ip) {
					return nil, fmt.Errorf("%w: dial IP %s is not 127.0.0.1 or ::1", ErrNonLoopbackOllama, ip.String())
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			if !strings.EqualFold(host, "localhost") {
				return nil, fmt.Errorf("%w: hostname %q is not localhost", ErrNonLoopbackOllama, host)
			}

			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%w: resolve %q failed: %v", ErrNonLoopbackOllama, host, err)
			}
			for _, resolved := range ips {
				if !isStrictLoopbackIP(resolved.IP) {
					return nil, fmt.Errorf("%w: %q resolved to non-loopback IP %s", ErrNonLoopbackOllama, host, resolved.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

func isStrictLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Equal(net.IPv4(127, 0, 0, 1))
	}
	return ip.Equal(net.IPv6loopback)
}
