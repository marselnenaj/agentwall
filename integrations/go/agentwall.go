// Package agentwall provides a zero-dependency Go net/http middleware client for AgentWall.
//
// Security invariants:
//   - Strict loopback-only SSRF guard (net.ParseIP.IsLoopback; rejects 127.evil.com!)
//   - Disables HTTP redirects on all daemon calls
//   - Protects loopback, RFC1918, link-local, CGNAT, and Tailscale IPs from local self-banning
//   - Bounded buffered telemetry worker (prevents goroutine explosion under 404 floods)
//   - Constant-time HMAC-SHA256 stealth honeytoken verification across ALL duplicate headers
//   - Implements http.ResponseWriter Unwrap() so WebSockets and SSE streaming keep working
package agentwall

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	tokenSaltHexLen         = 8
	tokenTagHexLen          = 24
	tokenBodyHexLen         = tokenSaltHexLen + tokenTagHexLen
	perValueTokenCandidates = 8
	maxTokenCandidatesTotal = 64
	maxTokenScanBytes       = 4096
	maxTelemetryQueue       = 512
	maxLocalBans            = 50000
	maxBansResponseBytes    = 16 << 20
)

var (
	offensiveUAMarkers = []string{
		"artex-enrich/", "norma/", "cyberstrike", "sqlmap", "nuclei",
		"nikto", "ffuf", "gobuster", "feroxbuster", "wpscan",
	}
	nonBrowserUATokens = append(append([]string{}, offensiveUAMarkers...),
		"curl/", "wget/", "python-requests", "python-urllib", "python/",
		"go-http-client", "httpx", "aiohttp", "okhttp", "axios/", "undici", "node-fetch",
	)
)

var (
	_, zeroV4Net, _      = net.ParseCIDR("0.0.0.0/8")
	_, cgnatNet, _       = net.ParseCIDR("100.64.0.0/10")
	_, tailscaleULANet, _ = net.ParseCIDR("fd7a:115c:a1e0::/48")
)

type telemetryEvent struct {
	IP                   string `json:"ip"`
	Method               string `json:"method"`
	Path                 string `json:"path"`
	Status               int    `json:"status"`
	CanaryToken          string `json:"canary_token,omitempty"`
	CanaryTokenViaHeader bool   `json:"canary_token_via_header,omitempty"`
	SecFetchSite         string `json:"sec_fetch_site,omitempty"`
	SecFetchMode         string `json:"sec_fetch_mode,omitempty"`
	SecFetchDest         string `json:"sec_fetch_dest,omitempty"`
	ContentType          string `json:"content_type,omitempty"`
	UserAgent            string `json:"user_agent,omitempty"`
	Host                 string `json:"host,omitempty"`
	XApiVersion          string `json:"x_api_version,omitempty"`
	Origin               string `json:"origin,omitempty"`
}

func truncateHeader(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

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

// Client maintains an in-RAM ban cache and reports batched zero-PII telemetry to AgentWall.
type Client struct {
	baseURL        string
	internalToken  string
	hmacSecret     []byte
	canaryPrefixes []string
	tokenRe        *regexp.Regexp
	syncInterval   time.Duration
	httpClient     *http.Client
	getClientIP    func(*http.Request) string

	mu         sync.RWMutex
	bans       map[string]time.Time
	telemetryQ chan telemetryEvent
	stopCh     chan struct{}
	workerOnce sync.Once
	closeOnce  sync.Once
}

// NormalizeIP canonicalizes an IPv4/IPv6 string (stripping ports, brackets, scope, and ::ffff:).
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

// IsProtectedIP returns true for loopback, RFC1918, link-local, CGNAT, Tailscale ULA, or invalid IPs.
func IsProtectedIP(raw string) bool {
	canon := NormalizeIP(raw)
	if canon == "" {
		return true
	}
	ip := net.ParseIP(canon)
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if zeroV4Net != nil && zeroV4Net.Contains(ip) {
		return true
	}
	if cgnatNet != nil && cgnatNet.Contains(ip) {
		return true
	}
	if tailscaleULANet != nil && tailscaleULANet.Contains(ip) {
		return true
	}
	return false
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
	isLoopback := host == "localhost"
	if !isLoopback {
		if parsedIP := net.ParseIP(host); parsedIP != nil {
			isLoopback = parsedIP.IsLoopback()
		}
	}
	if !cfg.AllowNonLoopback && !isLoopback {
		return nil, errors.New("refusing non-loopback AgentWall BaseURL")
	}

	prefixes := make([]string, len(cfg.CanaryPrefixes))
	copy(prefixes, cfg.CanaryPrefixes)
	if len(prefixes) == 0 {
		prefixes = []string{"ak_live_", "sk_live_"}
	}
	sort.Slice(prefixes, func(i, j int) bool { return len(prefixes[i]) > len(prefixes[j]) })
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

	httpClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{
		baseURL:        u.Scheme + "://" + u.Host,
		internalToken:  cfg.InternalToken,
		hmacSecret:     cfg.HMACSecret,
		canaryPrefixes: prefixes,
		tokenRe:        rx,
		syncInterval:   syncInterval,
		httpClient:     httpClient,
		getClientIP:    cfg.GetClientIP,
		bans:           make(map[string]time.Time),
		telemetryQ:     make(chan telemetryEvent, maxTelemetryQueue),
		stopCh:         make(chan struct{}),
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
			continue
		}
		if _, err := hex.DecodeString(body); err != nil {
			continue
		}
		salt := body[:tokenSaltHexLen]
		tag := body[tokenSaltHexLen:]
		mac := hmac.New(sha256.New, c.hmacSecret)
		mac.Write([]byte("v2:verify:" + prefix + ":" + salt))
		expected := hex.EncodeToString(mac.Sum(nil))[:tokenTagHexLen]
		if subtle.ConstantTimeCompare([]byte(tag), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

// IsBanned checks the O(1) in-RAM ban map (protected IPs always return false).
func (c *Client) IsBanned(ip string) bool {
	canon := NormalizeIP(ip)
	if canon == "" || IsProtectedIP(canon) {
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

// SyncBans pulls active bans from GET /internal/bans?format=compact. Fails open on error.
func (c *Client) SyncBans(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/internal/bans?format=compact", nil)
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBansResponseBytes))
	if err != nil {
		return err
	}
	var payload struct {
		Bans []json.RawMessage `json:"bans"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	now := time.Now()
	next := make(map[string]time.Time, len(payload.Bans))
	for _, item := range payload.Bans {
		var ipStr string
		var expSec float64
		var pair []any
		if json.Unmarshal(item, &pair) == nil && len(pair) >= 2 {
			if s, ok := pair[0].(string); ok {
				ipStr = s
			}
			if f, ok := pair[1].(float64); ok {
				expSec = f
			}
		} else {
			var obj struct {
				IP        string  `json:"ip"`
				ExpiresAt float64 `json:"expires_at"`
			}
			if json.Unmarshal(item, &obj) == nil {
				ipStr = obj.IP
				expSec = obj.ExpiresAt
			}
		}
		canon := NormalizeIP(ipStr)
		exp := time.Unix(int64(expSec), 0)
		if canon != "" && !IsProtectedIP(canon) && exp.After(now) {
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

// Close stops the background telemetry worker goroutine cleanly.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.stopCh)
	})
}

func (c *Client) ensureTelemetryWorker() {
	c.workerOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			batch := make([]telemetryEvent, 0, 100)
			flush := func() {
				if len(batch) == 0 {
					return
				}
				c.postTelemetryBatch(batch)
				batch = batch[:0]
			}
			for {
				select {
				case <-c.stopCh:
					flush()
					return
				case ev := <-c.telemetryQ:
					batch = append(batch, ev)
					if len(batch) >= 100 {
						flush()
					}
				case <-ticker.C:
					flush()
				}
			}
		}()
	})
}

func (c *Client) postTelemetryBatch(events []telemetryEvent) {
	raw, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return
	}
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
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
		var res struct {
			Results []struct {
				IP        string  `json:"ip"`
				Banned    bool    `json:"banned"`
				ExpiresAt float64 `json:"expires_at"`
			} `json:"results"`
		}
		if json.Unmarshal(body, &res) == nil {
			for _, r := range res.Results {
				canon := NormalizeIP(r.IP)
				if r.Banned && r.ExpiresAt > 0 && canon != "" && !IsProtectedIP(canon) {
					c.mu.Lock()
					c.bans[canon] = time.Unix(int64(r.ExpiresAt), 0)
					c.mu.Unlock()
				}
			}
		}
	}
}

func (c *Client) enqueueTelemetry(ev telemetryEvent) {
	if ev.IP == "" || IsProtectedIP(ev.IP) {
		return
	}
	c.ensureTelemetryWorker()
	select {
	case c.telemetryQ <- ev:
	default:
		// Drop cleanly when bounded queue is full (prevents memory/goroutine exhaustion)
	}
}

func isTokenLeftBoundary(b byte) bool {
	return !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_')
}

func isTokenRightBoundary(b byte) bool {
	return !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F'))
}

func expandScanValues(raw string) []string {
	if len(raw) > maxTokenScanBytes {
		raw = raw[:maxTokenScanBytes]
	}
	out := []string{raw}
	if strings.ContainsRune(raw, '%') {
		if dec, err := url.QueryUnescape(raw); err == nil && dec != raw {
			out = append(out, dec)
		}
	}
	trimmed := strings.TrimLeft(raw, " \t")
	if len(trimmed) > 6 && strings.EqualFold(trimmed[:6], "basic ") {
		b64 := strings.TrimSpace(trimmed[6:])
		if len(b64) > 256 {
			b64 = b64[:256]
		}
		if dec, err := base64.StdEncoding.DecodeString(b64); err == nil && len(dec) > 0 {
			out = append(out, string(dec))
		}
	}
	return out
}

func (c *Client) scanTokenValues(values []string) string {
	seen := make(map[string]struct{}, maxTokenCandidatesTotal)
	totalChecked := 0
	for _, val := range values {
		if val == "" {
			continue
		}
		perValChecked := 0
		for _, text := range expandScanValues(val) {
			for _, loc := range c.tokenRe.FindAllStringIndex(text, -1) {
				start, end := loc[0], loc[1]
				// Enforce identical left/right word & hex boundaries as Python/JS lookarounds
				if start > 0 && !isTokenLeftBoundary(text[start-1]) {
					continue
				}
				if end < len(text) && !isTokenRightBoundary(text[end]) {
					continue
				}
				tok := text[start:end]
				if _, ok := seen[tok]; ok {
					continue
				}
				seen[tok] = struct{}{}
				if perValChecked >= perValueTokenCandidates || totalChecked >= maxTokenCandidatesTotal {
					break
				}
				perValChecked++
				totalChecked++
				if c.VerifyHoneytoken(tok) {
					return tok
				}
			}
			if perValChecked >= perValueTokenCandidates || totalChecked >= maxTokenCandidatesTotal {
				break
			}
		}
	}
	return ""
}

func (c *Client) detectVerifiedHoneytokenWithSource(r *http.Request) (string, bool) {
	if len(c.hmacSecret) == 0 || c.tokenRe == nil {
		return "", false
	}
	// Scan unforgeable auth headers FIRST with per-header value caps & per-value budgets
	authVals := make([]string, 0, 8)
	for _, hName := range []string{"Authorization", "Proxy-Authorization", "X-API-Key", "X-Auth-Token"} {
		vals := r.Header.Values(hName)
		if len(vals) > 4 {
			vals = vals[:4]
		}
		authVals = append(authVals, vals...)
	}
	if tok := c.scanTokenValues(authVals); tok != "" {
		return tok, true
	}

	urlVals := []string{r.URL.RequestURI()}
	for _, hName := range []string{"Cookie", "Referer"} {
		vals := r.Header.Values(hName)
		if len(vals) > 4 {
			vals = vals[:4]
		}
		urlVals = append(urlVals, vals...)
	}
	if tok := c.scanTokenValues(urlVals); tok != "" {
		return tok, false
	}
	return "", false
}

func isBrowserCrossSite(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		return false
	}
	secSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if secSite != "cross-site" {
		return false
	}
	uaLow := strings.ToLower(r.Header.Get("User-Agent"))
	for _, tok := range nonBrowserUATokens {
		if strings.Contains(uaLow, tok) {
			return false
		}
	}
	secDest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	secMode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if secDest == "" && secMode == "" {
		return false
	}
	if r.Method == http.MethodPost {
		switch secDest {
		case "", "empty", "document", "iframe", "frame":
		default:
			return false
		}
		ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
		switch ct {
		case "", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data":
		default:
			return false
		}
	}
	return true
}

func hasOffensiveUA(ua string) bool {
	low := strings.ToLower(ua)
	for _, m := range offensiveUAMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func (c *Client) setLocalBan(ip string, exp time.Time) {
	if ip == "" || IsProtectedIP(ip) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.bans[ip]; !exists && len(c.bans) >= maxLocalBans {
		now := time.Now()
		for k, v := range c.bans {
			if now.After(v) {
				delete(c.bans, k)
			}
			if len(c.bans) < maxLocalBans {
				break
			}
		}
		if len(c.bans) >= maxLocalBans {
			for k := range c.bans {
				delete(c.bans, k)
				break
			}
		}
	}
	c.bans[ip] = exp
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Unwrap preserves http.ResponseController, Flusher (SSE), and Hijacker (WebSockets).
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack preserves WebSocket upgrades for libraries using direct type assertions (e.g. gorilla/websocket).
func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not implement http.Hijacker")
	}
	return h.Hijack()
}

// Middleware wraps an http.Handler with O(1) ban checks, stealth honeytoken interception, and batched 4xx telemetry.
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

		if tok, viaAuthHeader := c.detectVerifiedHoneytokenWithSource(r); tok != "" {
			secSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
			secMode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
			secDest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
			ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
			crossSite := isBrowserCrossSite(r)
			if (!crossSite || viaAuthHeader) && ip != "" && !IsProtectedIP(ip) {
				c.setLocalBan(ip, time.Now().Add(7*24*time.Hour))
				reqHost := r.Header.Get("X-Forwarded-Host")
				if reqHost == "" {
					reqHost = r.Host
				}
				c.enqueueTelemetry(telemetryEvent{
					IP:                   ip,
					Method:               r.Method,
					Path:                 r.URL.Path,
					Status:               http.StatusForbidden,
					CanaryToken:          tok,
					CanaryTokenViaHeader: viaAuthHeader,
					SecFetchSite:         secSite,
					SecFetchMode:         secMode,
					SecFetchDest:         secDest,
					ContentType:          truncateHeader(ct, 64),
					UserAgent:            truncateHeader(r.Header.Get("User-Agent"), 160),
					Host:                 truncateHeader(reqHost, 128),
				})
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		ua := r.Header.Get("User-Agent")
		if ((rec.status >= 400 && rec.status < 500) || hasOffensiveUA(ua)) && ip != "" && !IsProtectedIP(ip) {
			reqHost := r.Header.Get("X-Forwarded-Host")
			if reqHost == "" {
				reqHost = r.Host
			}
			ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
			c.enqueueTelemetry(telemetryEvent{
				IP:           ip,
				Method:       r.Method,
				Path:         r.URL.Path,
				Status:       rec.status,
				SecFetchSite: strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))),
				SecFetchMode: strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))),
				SecFetchDest: strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))),
				ContentType:  truncateHeader(ct, 64),
				UserAgent:    truncateHeader(ua, 160),
				Host:         truncateHeader(reqHost, 128),
				XApiVersion:  truncateHeader(r.Header.Get("X-Api-Version"), 128),
				Origin:       truncateHeader(r.Header.Get("Origin"), 160),
			})
		}
	})
}
