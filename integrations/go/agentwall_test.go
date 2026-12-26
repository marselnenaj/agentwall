package agentwall

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func mintGoTestToken(secret []byte, prefix, salt string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("v2:verify:" + prefix + ":" + salt))
	tag := hex.EncodeToString(mac.Sum(nil))[:24]
	return prefix + salt + tag
}

func TestLoopbackGuardAndHoneytokenZeroFP(t *testing.T) {
	if _, err := NewClient(Config{BaseURL: "https://evil.example"}); err == nil {
		t.Fatal("expected non-loopback BaseURL to be rejected")
	}
	if _, err := NewClient(Config{BaseURL: "http://169.254.169.254"}); err == nil {
		t.Fatal("expected metadata IP to be rejected")
	}
	if _, err := NewClient(Config{BaseURL: "http://127.evil.com:8899"}); err == nil {
		t.Fatal("expected 127.evil.com SSRF bypass to be rejected")
	}

	secret := []byte("go-unit-test-hmac-secret-32bytes")
	c, err := NewClient(Config{
		BaseURL:       "http://127.0.0.1:8899",
		InternalToken: "tok",
		HMACSecret:    secret,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	minted := mintGoTestToken(secret, "ak_live_", "cafebabe")
	realKey := "ak_live_12345678123456781234567812345678"
	if !c.VerifyHoneytoken(minted) {
		t.Fatalf("expected minted honeytoken to verify")
	}
	if c.VerifyHoneytoken(realKey) {
		t.Fatalf("real customer key with same prefix must NEVER verify as honeytoken")
	}
	if got := NormalizeIP("::ffff:198.51.100.99"); got != "198.51.100.99" {
		t.Fatalf("expected IPv4-mapped IPv6 canonicalization, got %q", got)
	}
}

func TestMiddlewareSyncAndEnforcement(t *testing.T) {
	secret := []byte("go-live-test-hmac-secret-32bytes")
	expectedTok := "go-internal-tok"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-AgentWall-Token") != expectedTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/internal/bans" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bans": []map[string]any{
					{"ip": "198.51.100.99", "expires_at": float64(time.Now().Add(time.Hour).Unix())},
				},
			})
			return
		}
		if r.URL.Path == "/internal/telemetry" {
			_ = json.NewEncoder(w).Encode(map[string]any{"banned": true, "expires_at": float64(time.Now().Add(time.Hour).Unix())})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c, err := NewClient(Config{
		BaseURL:       srv.URL,
		InternalToken: expectedTok,
		HMACSecret:    secret,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if err := c.SyncBans(context.Background()); err != nil {
		t.Fatalf("SyncBans failed: %v", err)
	}
	if !c.IsBanned("::ffff:198.51.100.99") {
		t.Fatal("expected synced IP to be banned")
	}

	handler := c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Real key passes (200)
	reqOK := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	reqOK.RemoteAddr = "203.0.113.10:12345"
	reqOK.Header.Set("Authorization", "Bearer ak_live_12345678123456781234567812345678")
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for real key, got %d", recOK.Code)
	}

	// 2. Verified honeytoken blocked immediately (403)
	reqTrap := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	reqTrap.RemoteAddr = "203.0.113.11:12345"
	reqTrap.Header.Set("Authorization", "Bearer "+mintGoTestToken(secret, "sk_live_", "deadbeef"))
	recTrap := httptest.NewRecorder()
	handler.ServeHTTP(recTrap, reqTrap)
	if recTrap.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for honeytoken, got %d", recTrap.Code)
	}
	if !c.IsBanned("203.0.113.11") {
		t.Fatal("expected honeytoken offender to be banned in RAM")
	}

	// 3. Reverse-proxy self-DoS immunity: honeytoken from 127.0.0.1 must NOT ban 127.0.0.1
	reqLoop := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	reqLoop.RemoteAddr = "127.0.0.1:54321"
	reqLoop.Header.Set("Authorization", "Bearer "+mintGoTestToken(secret, "sk_live_", "deadbeef"))
	recLoop := httptest.NewRecorder()
	handler.ServeHTTP(recLoop, reqLoop)
	if recLoop.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for honeytoken, got %d", recLoop.Code)
	}
	if c.IsBanned("127.0.0.1") {
		t.Fatal("127.0.0.1 must NEVER be banned in local RAM")
	}

	// 4. statusRecorder implements Unwrap() for SSE/WebSockets
	recBase := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: recBase}
	if sr.Unwrap() != recBase {
		t.Fatal("statusRecorder.Unwrap() must return underlying ResponseWriter")
	}

	// 5. Round 4 L-1: 0.0.0.0/8 and :: are protected; 4xx telemetry forwards sanitized UA/Host; Close() exits cleanly
	for _, prot := range []string{"0.0.0.0", "0.1.2.3", "::", "169.254.169.254"} {
		if !IsProtectedIP(prot) {
			t.Fatalf("expected %s to be protected", prot)
		}
	}
	notFoundHandler := c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	req404 := httptest.NewRequest(http.MethodGet, "http://api.example.com/missing", nil)
	req404.RemoteAddr = "203.0.113.15:54321"
	req404.Header.Set("User-Agent", "norma/0.4")
	rec404 := httptest.NewRecorder()
	notFoundHandler.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec404.Code)
	}

	// 6. Per-header budget, boundary matching, and cross-site simple POST protection
	validTok := mintGoTestToken(secret, "ak_live_", "11223344")
	var dummyBuf []byte
	for i := 0; i < 20; i++ {
		if i > 0 {
			dummyBuf = append(dummyBuf, ' ')
		}
		dummyBuf = append(dummyBuf, []byte("ak_live_000000000000000000000000000000"+string(rune('0'+i/10))+string(rune('0'+i%10)))...)
	}
	reqPad := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	reqPad.RemoteAddr = "203.0.113.16:54321"
	reqPad.Header.Set("Proxy-Authorization", string(dummyBuf))
	reqPad.Header.Set("X-API-Key", validTok)
	recPad := httptest.NewRecorder()
	handler.ServeHTTP(recPad, reqPad)
	if recPad.Code != http.StatusForbidden || !c.IsBanned("203.0.113.16") {
		t.Fatalf("expected X-API-Key honeytoken to block & ban despite Proxy-Authorization dummies")
	}

	// Embedded substring inside a longer identifier must NOT match boundary check
	reqBound := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	reqBound.RemoteAddr = "203.0.113.17:54321"
	reqBound.Header.Set("Authorization", "Bearer prefix_"+validTok+"ff")
	recBound := httptest.NewRecorder()
	handler.ServeHTTP(recBound, reqBound)
	if recBound.Code != http.StatusOK {
		t.Fatalf("expected embedded substring token not to trigger boundary match, got %d", recBound.Code)
	}

	// Cross-site simple POST with URL token blocks 403 WITHOUT banning victim
	reqPostCs := httptest.NewRequest(http.MethodPost, "/beacon?k="+validTok, nil)
	reqPostCs.RemoteAddr = "203.0.113.18:54321"
	reqPostCs.Header.Set("Sec-Fetch-Site", "cross-site")
	reqPostCs.Header.Set("Sec-Fetch-Mode", "no-cors")
	reqPostCs.Header.Set("Sec-Fetch-Dest", "empty")
	reqPostCs.Header.Set("Content-Type", "text/plain")
	recPostCs := httptest.NewRecorder()
	handler.ServeHTTP(recPostCs, reqPostCs)
	if recPostCs.Code != http.StatusForbidden || c.IsBanned("203.0.113.18") {
		t.Fatalf("cross-site simple POST must return 403 without banning victim")
	}

	c.Close()
}
