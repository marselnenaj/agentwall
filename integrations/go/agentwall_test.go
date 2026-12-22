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
}
