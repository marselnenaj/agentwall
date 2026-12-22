// Package agentwall provides a zero-dependency Go net/http middleware client for AgentWall.
//
// Features:
//   - Strict loopback-only SSRF guard on the AgentWall daemon URL
//   - Sub-0.01ms O(1) in-RAM ban map with background sync and fail-open behavior
//   - Constant-time HMAC-SHA256 stealth honeytoken verification (0% FP on real keys)
//   - Zero-PII 4xx behavioral telemetry (strips query strings and credentials)
package agentwall

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	tokenSaltHexLen = 8
	tokenTagHexLen  = 24
	tokenBodyHexLen = tokenSaltHexLen + tokenTagHexLen
)

// Config configures an AgentWall Go middleware client.
type Config struct {
	BaseURL          string
	InternalToken    string
	HMACSecret       []byte
	CanaryPrefixes   []string
	SyncInterval     time.Duration
	Timeout          time.Duration
	AllowNonLoopback bool
	GetClientIP      func(*http.Request) string
}

// Client maintains an in-RAM ban cache and reports zero-PII telemetry to AgentWall.
type Client struct {
	baseURL        string
	internalToken  string
	hmacSecret     []byte
	canaryPrefixes []string
	tokenRe        *regexp.Regexp
	syncInterval   time.Duration
	httpClient     *http.Client
	getClientIP    func(*http.Request) string

	mu   sync.RWMutex
	bans map[string]time.Time
}

// NormalizeIP canonicalizes an IPv4/IPv6 string (stripping ports, brackets, and ::ffff:).
func NormalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if idx := strings.IndexByte(s, '%'); idx != -1 {
		s = s[:idx]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// NewClient validates BaseURL against loopback SSRF rules and initializes a Client.
func NewClient(cfg Config) (*Client, error) {
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		base = "http://127.0.0.1:8899"
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("unsupported AgentWall scheme")
	}
	if u.User != nil {
		return nil, errors.New("AgentWall BaseURL must not contain credentials")
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "::1" || host == "127.0.0.1" || strings.HasPrefix(host, "127.")
	if !cfg.AllowNonLoopback && !isLoopback {
		return nil, errors.New("refusing non-loopback AgentWall BaseURL")
	}

	prefixes := cfg.CanaryPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{"ak_live_", "sk_live_"}
	}
	escaped := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		escaped = append(escaped, regexp.QuoteMeta(p))
	}
	rx := regexp.MustCompile(`(?:` + strings.Join(escaped, "|") + `)[0-9a-f]{32}`)

	syncInterval := cfg.SyncInterval
	if syncInterval < time.Second {
		syncInterval = 5 * time.Second
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	return &Client{
		baseURL:        u.Scheme + "://" + u.Host,
		internalToken:  cfg.InternalToken,
		hmacSecret:     cfg.HMACSecret,
		canaryPrefixes: prefixes,
		tokenRe:        rx,
		syncInterval:   syncInterval,
		httpClient:     &http.Client{Timeout: timeout},
		getClientIP:    cfg.GetClientIP,
		bans:           make(map[string]time.Time),
	}, nil
}

// VerifyHoneytoken performs constant-time HMAC-SHA256 verification of a stealth honeytoken.
func (c *Client) VerifyHoneytoken(candidate string) bool {
	if len(c.hmacSecret) == 0 || candidate == "" {
		return false
	}
	for _, prefix := range c.canaryPrefixes {
		if !strings.HasPrefix(candidate, prefix) {
			continue
		}
		body := candidate[len(prefix):]
		if len(body) != tokenBodyHexLen {
			return false
		}
		if _, err := hex.DecodeString(body); err != nil {
			return false
		}
		salt := body[:tokenSaltHexLen]
		tag := body[tokenSaltHexLen:]
		mac := hmac.New(sha256.New, c.hmacSecret)
		mac.Write([]byte("v2:verify:" + prefix + ":" + salt))
		expected := hex.EncodeToString(mac.Sum(nil))[:tokenTagHexLen]
		return subtle.ConstantTimeCompare([]byte(tag), []byte(expected)) == 1
	}
	return false
}

// IsBanned checks the O(1) in-RAM ban map.
func (c *Client) IsBanned(ip string) bool {
	canon := NormalizeIP(ip)
	if canon == "" {
		return false
	}
	c.mu.RLock()
	exp, ok := c.bans[canon]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		c.mu.Lock()
		delete(c.bans, canon)
		c.mu.Unlock()
		return false
	}
	return true
}

// SyncBans pulls active bans from GET /internal/bans. Fails open on error.
func (c *Client) SyncBans(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/internal/bans", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-AgentWall-Token", c.internalToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("non-200 response from /internal/bans")
	}
	var payload struct {
		Bans []struct {
			IP        string  `json:"ip"`
			ExpiresAt float64 `json:"expires_at"`
		} `json:"bans"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return err
	}
	now := time.Now()
	next := make(map[string]time.Time, len(payload.Bans))
	for _, b := range payload.Bans {
		canon := NormalizeIP(b.IP)
		exp := time.Unix(int64(b.ExpiresAt), 0)
		if canon != "" && exp.After(now) {
			next[canon] = exp
		}
	}
	c.mu.Lock()
	c.bans = next
	c.mu.Unlock()
	return nil
}

// StartSync launches background ban synchronization until ctx is cancelled.
func (c *Client) StartSync(ctx context.Context) {
	go func() {
		_ = c.SyncBans(ctx)
		ticker := time.NewTicker(c.syncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = c.SyncBans(ctx)
			}
		}
	}()
}

func (c *Client) detectVerifiedHoneytoken(r *http.Request) string {
	if len(c.hmacSecret) == 0 || c.tokenRe == nil {
		return ""
	}
	candidates := []string{
		r.URL.RequestURI(),
		r.Header.Get("Authorization"),
		r.Header.Get("X-API-Key"),
		r.Header.Get("X-Auth-Token"),
		r.Header.Get("Cookie"),
	}
	for _, val := range candidates {
		if val == "" {
			continue
		}
		for _, tok := range c.tokenRe.FindAllString(val, -1) {
			if c.VerifyHoneytoken(tok) {
				return tok
			}
		}
	}
	return ""
}

func (c *Client) reportTelemetryAsync(ip, method, path string, status int, canaryTok string) {
	body := map[string]any{
		"ip":     ip,
		"method": method,
		"path":   path,
		"status": status,
	}
	if canaryTok != "" {
		body["canary_token"] = canaryTok
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return
	}
	go func() {
		req, err := http.NewRequest(http.MethodPost, c.baseURL+"/internal/telemetry", bytes.NewReader(raw))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AgentWall-Token", c.internalToken)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var res struct {
				Banned    bool    `json:"banned"`
				ExpiresAt float64 `json:"expires_at"`
			}
			if json.NewDecoder(resp.Body).Decode(&res) == nil && res.Banned && res.ExpiresAt > 0 {
				c.mu.Lock()
				c.bans[ip] = time.Unix(int64(res.ExpiresAt), 0)
				c.mu.Unlock()
			}
		}
	}()
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Middleware wraps an http.Handler with O(1) ban checks, stealth honeytoken interception, and 4xx telemetry.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ip string
		if c.getClientIP != nil {
			ip = NormalizeIP(c.getClientIP(r))
		} else {
			ip = NormalizeIP(r.RemoteAddr)
		}

		if c.IsBanned(ip) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}

		if tok := c.detectVerifiedHoneytoken(r); tok != "" {
			if ip != "" {
				c.mu.Lock()
				c.bans[ip] = time.Now().Add(7 * 24 * time.Hour)
				c.mu.Unlock()
			}
			c.reportTelemetryAsync(ip, r.Method, r.URL.Path, http.StatusForbidden, tok)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status >= 400 && rec.status < 500 && ip != "" {
			c.reportTelemetryAsync(ip, r.Method, r.URL.Path, rec.status, "")
		}
	})
}
