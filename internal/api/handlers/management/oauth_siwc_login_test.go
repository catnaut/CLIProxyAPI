package management

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func makeSIWCTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return hdr + "." + base64.RawURLEncoding.EncodeToString(raw) + ".sig"
}

type standaloneSIWCOAuthService struct {
	tokenData *codex.CodexSIWCTokenData
}

func (s *standaloneSIWCOAuthService) GenerateSIWCAuthURL(state, nonce, deviceID, redirect string, pkce *codex.PKCECodes) (string, error) {
	return codex.NewCodexAuth(nil).GenerateSIWCAuthURL(state, nonce, deviceID, redirect, pkce)
}

func (s *standaloneSIWCOAuthService) ExchangeSIWCCodeForTokens(_ context.Context, _, clientID, _, deviceID string, _ *codex.PKCECodes) (*codex.CodexSIWCTokenData, error) {
	cp := *s.tokenData
	cp.ClientID = clientID
	cp.DeviceID = deviceID
	return &cp, nil
}

func TestStartSIWCLoginStandaloneFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newOAuthSessionStore(time.Minute)
	replaceOAuthSessionStoreForTest(t, store)

	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	fileStore := sdkauth.NewFileTokenStore()
	fileStore.SetBaseDir(dir)
	manager := coreauth.NewManager(fileStore, nil, nil)
	manager.SetConfig(cfg)

	idToken := makeSIWCTestJWT(t, map[string]any{
		"email": "siwc-user@example.com",
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-siwc-1234",
			"chatgpt_plan_type":  "pro",
		},
	})
	svc := &standaloneSIWCOAuthService{
		tokenData: &codex.CodexSIWCTokenData{
			AccessToken:  "siwc-standalone-access",
			RefreshToken: "siwc-standalone-refresh",
			IDToken:      idToken,
			Scope:        codex.SIWCScope,
			Scopes:       strings.Fields(codex.SIWCScope),
			Expire:       time.Now().Add(57 * time.Minute).UTC().Format(time.RFC3339),
			ExpiresAt:    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			LastRefresh:  time.Now().UTC().Format(time.RFC3339),
		},
	}

	h := &Handler{
		cfg:              cfg,
		authManager:      manager,
		tokenStore:       fileStore,
		siwcOAuthFactory: func(*config.Config, string) siwcOAuthService { return svc },
	}
	router := gin.New()
	router.POST("/siwc/login", h.StartSIWCLogin)
	router.POST("/callback", h.PostOAuthCallbackV8)
	router.GET("/status", h.GetAuthStatus)
	router.GET("/siwc/status", h.GetSIWCStatus)

	// Start standalone SIWC login with empty body (zero pre-existing Codex auth files).
	req := httptest.NewRequest(http.MethodPost, "/siwc/login", nil)
	wStart := httptest.NewRecorder()
	router.ServeHTTP(wStart, req)
	if wStart.Code != http.StatusOK {
		t.Fatalf("StartSIWCLogin status = %d body = %s", wStart.Code, wStart.Body.String())
	}
	var startResp struct {
		Status    string `json:"status"`
		URL       string `json:"url"`
		State     string `json:"state"`
		Flow      string `json:"flow"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(wStart.Body.Bytes(), &startResp); err != nil {
		t.Fatal(err)
	}
	if startResp.Flow != "siwc_login" || startResp.State == "" || !strings.Contains(startResp.URL, "client_id=dynamic_agent_client") {
		t.Fatalf("unexpected start response: %s", wStart.Body.String())
	}

	// Submit loopback callback URL.
	cbURL := codex.SIWCRedirectURI + "?code=siwc-code-1&client_id=oaiapp_standalone&state=" + url.QueryEscape(startResp.State)
	wCB := siwcRequest(t, router, http.MethodPost, "/callback", map[string]any{"redirect_url": cbURL})
	if wCB.Code != http.StatusOK {
		t.Fatalf("callback status = %d body = %s", wCB.Code, wCB.Body.String())
	}

	// Wait for async exchange completion.
	deadline := time.Now().Add(3 * time.Second)
	for {
		wSt := httptest.NewRecorder()
		router.ServeHTTP(wSt, httptest.NewRequest(http.MethodGet, "/status?state="+url.QueryEscape(startResp.State), nil))
		var st map[string]any
		_ = json.Unmarshal(wSt.Body.Bytes(), &st)
		if st["status"] == "ok" {
			break
		}
		if st["status"] == "error" {
			t.Fatalf("standalone SIWC login failed: %s", wSt.Body.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for standalone SIWC login: %s", wSt.Body.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Verify file persisted cleanly without outer Codex tokens.
	entries, errReadDir := os.ReadDir(dir)
	if errReadDir != nil {
		t.Fatal(errReadDir)
	}
	var savedName string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			savedName = entry.Name()
		}
	}
	if !strings.HasPrefix(savedName, "codex-siwc-") {
		t.Fatalf("expected codex-siwc-*.json file, got %q", savedName)
	}
	rawBytes, errRead := os.ReadFile(filepath.Join(dir, savedName))
	if errRead != nil {
		t.Fatal(errRead)
	}
	var disk map[string]any
	if err := json.Unmarshal(rawBytes, &disk); err != nil {
		t.Fatal(err)
	}
	if disk["type"] != "codex" || disk["use_siwc"] != true || disk["plan_type"] != "pro" || disk["email"] != "siwc-user@example.com" {
		t.Fatalf("unexpected saved disk metadata: %s", rawBytes)
	}
	if _, hasOuterAccess := disk["access_token"]; hasOuterAccess {
		t.Fatalf("standalone SIWC file must not contain outer access_token: %s", rawBytes)
	}
	if _, hasOuterRefresh := disk["refresh_token"]; hasOuterRefresh {
		t.Fatalf("standalone SIWC file must not contain outer refresh_token: %s", rawBytes)
	}

	// Verify live registration in manager and SIWC status == valid.
	registered, ok := manager.GetByID(savedName)
	if !ok || registered == nil {
		t.Fatalf("standalone SIWC auth %q not registered in manager", savedName)
	}
	if registered.AuthKind() != coreauth.AuthKindOAuth || registered.CodexSIWCStatus(time.Now()) != coreauth.SIWCStatusValid {
		t.Fatalf("unexpected registered auth state: kind=%q siwc_status=%q", registered.AuthKind(), registered.CodexSIWCStatus(time.Now()))
	}
	if !registered.HasValidAccessToken(time.Now()) {
		t.Fatal("standalone SIWC auth must report HasValidAccessToken == true")
	}

	// Verify GetSIWCStatus endpoint returns valid.
	wStatus := httptest.NewRecorder()
	router.ServeHTTP(wStatus, httptest.NewRequest(http.MethodGet, "/siwc/status?name="+url.QueryEscape(savedName), nil))
	if wStatus.Code != http.StatusOK || !strings.Contains(wStatus.Body.String(), `"valid"`) {
		t.Fatalf("GetSIWCStatus = %d %s, want valid", wStatus.Code, wStatus.Body.String())
	}
}

func TestBuildStandaloneSIWCAuthRecordSanitizesClaims(t *testing.T) {
	idToken := makeSIWCTestJWT(t, map[string]any{
		"email": "../../etc/passwd\x00" + strings.Repeat("a", 200),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_plan_type": "/../../../../tmp/pwn",
		},
	})
	rec := buildStandaloneSIWCAuthRecord(&codex.CodexSIWCTokenData{
		AccessToken:  "access",
		RefreshToken: "refresh",
		IDToken:      idToken,
		ClientID:     "oaiapp_shared",
	}, "550e8400-e29b-41d4-a716-446655440000", "")
	if filepath.Base(rec.FileName) != rec.FileName || strings.ContainsAny(rec.FileName, "/\\\x00") || strings.Contains(rec.FileName, "..") || len(rec.FileName) > 200 {
		t.Fatalf("unsafe filename generated: %q", rec.FileName)
	}
	if !strings.HasPrefix(rec.FileName, "codex-siwc-") || !strings.HasSuffix(rec.FileName, ".json") {
		t.Fatalf("unexpected filename format: %q", rec.FileName)
	}
}
