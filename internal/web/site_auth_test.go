package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/sirupsen/logrus"
	"github.com/xurenlu/sslcat/internal/config"
	"github.com/xurenlu/sslcat/internal/security"
)

func TestSiteAuthConfigNormalizeAndValidate(t *testing.T) {
	t.Run("legacy default requires username and password", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:      "app.example.com",
			AuthEnabled: true,
			AuthUsers:   []config.ProxyAuthUser{{Username: "alice", Password: "secret"}},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.IsRequireUsername() || !cfg.IsPasswordEnabled() || cfg.IsWebAuthnEnabled() {
			t.Fatalf("unexpected effective flags: reqUser=%v pwd=%v webauthn=%v",
				cfg.IsRequireUsername(), cfg.IsPasswordEnabled(), cfg.IsWebAuthnEnabled())
		}
		if cfg.AuthSessionTimeout != 3600 || cfg.AuthCookieDomain != "app.example.com" {
			t.Fatalf("defaults not applied: timeout=%d cookieDomain=%q", cfg.AuthSessionTimeout, cfg.AuthCookieDomain)
		}
	})

	t.Run("password-only allows empty username", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:              "secret.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthUsers:           []config.ProxyAuthUser{{Username: "", Password: "only-password"}},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("password-only should be valid: %v", err)
		}
		if len(cfg.AuthUsers) != 1 || cfg.AuthUsers[0].Username != "" || cfg.AuthUsers[0].Password != "only-password" {
			t.Fatalf("unexpected normalized users: %+v", cfg.AuthUsers)
		}
	})

	t.Run("username + fingerprint allows empty auth_users", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:              "fp.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(true),
			AuthPasswordEnabled: config.BoolPtr(false),
			AuthWebAuthnEnabled: true,
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("username+fingerprint should be valid: %v", err)
		}
	})

	t.Run("fingerprint-only (no username, no password) is valid", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:              "passkey.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(false),
			AuthWebAuthnEnabled: true,
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("fingerprint-only should be valid: %v", err)
		}
	})

	t.Run("no auth method enabled fails validation", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:              "bad.example.com",
			AuthEnabled:         true,
			AuthPasswordEnabled: config.BoolPtr(false),
			AuthWebAuthnEnabled: false,
		}
		if err := cfg.NormalizeAndValidate(); err == nil {
			t.Fatal("expected error when neither password nor webauthn is enabled")
		}
	})
}

func TestSiteAuthPasswordOnlyLoginFlow(t *testing.T) {
	mgr := NewProxyAuthManager(logrus.New())
	authCfg := &config.SiteAuthConfig{
		Domain:              "pwdonly.example.com",
		AuthEnabled:         true,
		AuthRequireUsername: config.BoolPtr(false),
		AuthPasswordEnabled: config.BoolPtr(true),
		AuthUsers:           []config.ProxyAuthUser{{Password: "s3cr3t!"}},
		AuthSessionTimeout:  1800,
		AuthCookieDomain:    "pwdonly.example.com",
	}

	// 1. Login page must not include username input
	pageRec := httptest.NewRecorder()
	pageReq := httptest.NewRequest(http.MethodGet, "https://pwdonly.example.com/private", nil)
	mgr.ShowSiteLoginPage(pageRec, pageReq, authCfg, "")
	body := pageRec.Body.String()
	if strings.Contains(body, `name="username"`) {
		t.Fatalf("password-only login page must not render username field")
	}
	if !strings.Contains(body, `name="password"`) {
		t.Fatalf("password-only login page must render password field")
	}

	// 2. Wrong password rejected
	wrongForm := url.Values{"password": {"wrong"}}
	wrongReq := httptest.NewRequest(http.MethodPost, "https://pwdonly.example.com/private", strings.NewReader(wrongForm.Encode()))
	wrongReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrongRec := httptest.NewRecorder()
	if handled := mgr.ProcessSiteLogin(wrongRec, wrongReq, authCfg); !handled {
		t.Fatal("expected ProcessSiteLogin to handle POST")
	}
	if wrongRec.Code != http.StatusOK || !strings.Contains(wrongRec.Body.String(), "密码错误") {
		t.Fatalf("expected error page on wrong password, got code=%d", wrongRec.Code)
	}

	// 3. Correct password without username succeeds and sets cookie
	okForm := url.Values{"password": {"s3cr3t!"}}
	okReq := httptest.NewRequest(http.MethodPost, "https://pwdonly.example.com/private?x=1", strings.NewReader(okForm.Encode()))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okRec := httptest.NewRecorder()
	if handled := mgr.ProcessSiteLogin(okRec, okReq, authCfg); !handled {
		t.Fatal("expected ProcessSiteLogin to handle valid POST")
	}
	if okRec.Code != http.StatusFound {
		t.Fatalf("expected redirect 302, got %d", okRec.Code)
	}
	cookies := okRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after successful login")
	}

	// 4. Subsequent request with cookie passes CheckSiteAuth
	authedReq := httptest.NewRequest(http.MethodGet, "https://pwdonly.example.com/private?x=1", nil)
	for _, c := range cookies {
		authedReq.AddCookie(c)
	}
	if !mgr.CheckSiteAuth(authedReq, authCfg) {
		t.Fatal("expected CheckSiteAuth to succeed with valid session cookie")
	}
}

func TestSiteAuthFingerprintLoginPages(t *testing.T) {
	mgr := NewProxyAuthManager(logrus.New())

	t.Run("username + fingerprint only", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:              "ufp.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(true),
			AuthPasswordEnabled: config.BoolPtr(false),
			AuthWebAuthnEnabled: true,
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://ufp.example.com/", nil)
		mgr.ShowSiteLoginPage(rec, req, cfg, "")
		body := rec.Body.String()
		if !strings.Contains(body, `name="username"`) {
			t.Fatal("expected username input for username+fingerprint mode")
		}
		if strings.Contains(body, `name="password"`) {
			t.Fatal("must not render password input when password auth is disabled")
		}
		if !strings.Contains(body, "startWebAuthnLogin") {
			t.Fatal("expected WebAuthn login button/script")
		}
	})

	t.Run("fingerprint only without username", func(t *testing.T) {
		cfg := &config.SiteAuthConfig{
			Domain:              "fponly.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(false),
			AuthWebAuthnEnabled: true,
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://fponly.example.com/", nil)
		mgr.ShowSiteLoginPage(rec, req, cfg, "")
		body := rec.Body.String()
		if strings.Contains(body, `name="username"`) {
			t.Fatal("must not render username input in fingerprint-only mode")
		}
		if strings.Contains(body, `name="password"`) {
			t.Fatal("must not render password input in fingerprint-only mode")
		}
		if !strings.Contains(body, "startWebAuthnLogin") || !strings.Contains(body, "requireUsername = false") {
			t.Fatal("expected usernameless WebAuthn login script")
		}
	})
}

func TestStaticSiteAndPHPSiteAccessControlEnforcement(t *testing.T) {
	staticRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticRoot, "index.html"), []byte("SECRET_STATIC_CONTENT"), 0644); err != nil {
		t.Fatal(err)
	}
	phpRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(phpRoot, "index.php"), []byte("<?php echo 'hi'; ?>"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		StaticSites: []config.StaticSite{
			{
				Domain:              "static.example.com",
				Root:                staticRoot,
				Index:               "index.html",
				Enabled:             true,
				AuthEnabled:         true,
				AuthRequireUsername: config.BoolPtr(false),
				AuthPasswordEnabled: config.BoolPtr(true),
				AuthUsers:           []config.ProxyAuthUser{{Password: "static-pass"}},
				AuthSessionTimeout:  3600,
				AuthCookieDomain:    "static.example.com",
			},
		},
		PHPSites: []config.PHPSite{
			{
				Domain:              "php.example.com",
				Root:                phpRoot,
				Index:               "index.php",
				Enabled:             true,
				FCGIAddr:            "127.0.0.1:9000",
				AuthEnabled:         true,
				AuthRequireUsername: config.BoolPtr(false),
				AuthPasswordEnabled: config.BoolPtr(true),
				AuthUsers:           []config.ProxyAuthUser{{Password: "php-pass"}},
				AuthSessionTimeout:  3600,
				AuthCookieDomain:    "php.example.com",
			},
		},
	}

	log := logrus.New()
	s := &Server{
		config:           cfg,
		proxyAuthManager: NewProxyAuthManager(log),
		log:              log.WithField("test", "site_auth"),
	}

	// Static site: unauthenticated GET must receive login page, not static content
	req1 := httptest.NewRequest(http.MethodGet, "https://static.example.com/", nil)
	rec1 := httptest.NewRecorder()
	if !s.serveStatic(rec1, req1) {
		t.Fatal("expected serveStatic to handle static.example.com")
	}
	if strings.Contains(rec1.Body.String(), "SECRET_STATIC_CONTENT") {
		t.Fatal("unauthenticated static request leaked protected content")
	}
	if !strings.Contains(rec1.Body.String(), "访问认证") {
		t.Fatal("expected login page for unauthenticated static request")
	}

	// Static site: login with password-only
	loginForm := url.Values{"password": {"static-pass"}}
	req2 := httptest.NewRequest(http.MethodPost, "https://static.example.com/", strings.NewReader(loginForm.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec2 := httptest.NewRecorder()
	if !s.serveStatic(rec2, req2) {
		t.Fatal("expected serveStatic to handle login POST")
	}
	if rec2.Code != http.StatusFound {
		t.Fatalf("expected 302 after static site login, got %d", rec2.Code)
	}
	cookies := rec2.Result().Cookies()

	// Static site: authenticated GET receives actual file
	req3 := httptest.NewRequest(http.MethodGet, "https://static.example.com/", nil)
	for _, c := range cookies {
		req3.AddCookie(c)
	}
	rec3 := httptest.NewRecorder()
	if !s.serveStatic(rec3, req3) {
		t.Fatal("expected serveStatic to serve authenticated request")
	}
	if !strings.Contains(rec3.Body.String(), "SECRET_STATIC_CONTENT") {
		t.Fatalf("expected protected static file after login, got: %q", rec3.Body.String())
	}

	// PHP site: unauthenticated GET must receive login page
	phpReq1 := httptest.NewRequest(http.MethodGet, "https://php.example.com/", nil)
	phpRec1 := httptest.NewRecorder()
	if !s.servePHP(phpRec1, phpReq1) {
		t.Fatal("expected servePHP to handle php.example.com")
	}
	if !strings.Contains(phpRec1.Body.String(), "访问认证") {
		t.Fatal("expected login page for unauthenticated PHP site request")
	}

	// PHP site: password-only login succeeds and sets cookie
	phpForm := url.Values{"password": {"php-pass"}}
	phpReq2 := httptest.NewRequest(http.MethodPost, "https://php.example.com/", strings.NewReader(phpForm.Encode()))
	phpReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	phpRec2 := httptest.NewRecorder()
	if !s.servePHP(phpRec2, phpReq2) {
		t.Fatal("expected servePHP to handle login POST")
	}
	if phpRec2.Code != http.StatusFound || len(phpRec2.Result().Cookies()) == 0 {
		t.Fatalf("expected 302 with session cookie for PHP site login, got code=%d cookies=%d", phpRec2.Code, len(phpRec2.Result().Cookies()))
	}
}

func TestSiteWebAuthnStoreAndEnrollFlow(t *testing.T) {
	log := logrus.New()
	store, err := NewSiteWebAuthnStore("", log)
	if err != nil {
		t.Fatalf("init site webauthn store: %v", err)
	}
	defer store.Close()

	// IP address rejected
	if _, err := store.CreateEnrollToken("127.0.0.1", "", "dev"); err == nil {
		t.Fatal("expected IP address to be rejected for WebAuthn")
	}

	// Enroll token lifecycle
	tok, err := store.CreateEnrollToken("w3.niuwoai.com", "alice", "MacBook Touch ID")
	if err != nil {
		t.Fatalf("create enroll token: %v", err)
	}
	got, ok := store.GetEnrollToken(tok.Token)
	if !ok || got.Domain != "w3.niuwoai.com" || got.Username != "alice" {
		t.Fatalf("unexpected enroll token: ok=%v got=%+v", ok, got)
	}

	// Save credentials across two domains and verify domain isolation
	cred1 := &webauthn.Credential{ID: []byte("cred-1-raw-bytes"), PublicKey: []byte("pub-1")}
	cred2 := &webauthn.Credential{ID: []byte("cred-2-raw-bytes"), PublicKey: []byte("pub-2")}
	if err := store.SaveCredential("w3.niuwoai.com", "site:w3.niuwoai.com:u:alice", "alice", cred1, "MacBook"); err != nil {
		t.Fatalf("save cred1: %v", err)
	}
	if err := store.SaveCredential("other.example.com", "site:other.example.com:anon:1", "", cred2, "iPhone"); err != nil {
		t.Fatalf("save cred2: %v", err)
	}

	listW3, err := store.ListCredentials("w3.niuwoai.com")
	if err != nil || len(listW3) != 1 || listW3[0].Username != "alice" {
		t.Fatalf("unexpected w3 credentials: err=%v list=%+v", err, listW3)
	}
	listOther, err := store.ListCredentials("other.example.com")
	if err != nil || len(listOther) != 1 || listOther[0].Username != "" {
		t.Fatalf("unexpected other credentials: err=%v list=%+v", err, listOther)
	}

	// Named BeginLogin works for alice and rejects bob
	namedCfg := &config.SiteAuthConfig{
		Domain:              "w3.niuwoai.com",
		AuthEnabled:         true,
		AuthRequireUsername: config.BoolPtr(true),
		AuthPasswordEnabled: config.BoolPtr(false),
		AuthWebAuthnEnabled: true,
	}
	reqW3 := httptest.NewRequest(http.MethodPost, "https://w3.niuwoai.com/__sslcat_auth/webauthn/login/begin", nil)
	if _, _, err := store.BeginLogin(reqW3, namedCfg, "bob"); err == nil {
		t.Fatal("expected error for unregistered user bob")
	}
	optsNamed, sessNamed, err := store.BeginLogin(reqW3, namedCfg, "alice")
	if err != nil || sessNamed == "" || optsNamed["challenge"] == nil {
		t.Fatalf("named BeginLogin failed: err=%v sess=%q opts=%+v", err, sessNamed, optsNamed)
	}

	// Usernameless BeginLogin (discoverable) works for other.example.com
	anonCfg := &config.SiteAuthConfig{
		Domain:              "other.example.com",
		AuthEnabled:         true,
		AuthRequireUsername: config.BoolPtr(false),
		AuthPasswordEnabled: config.BoolPtr(false),
		AuthWebAuthnEnabled: true,
	}
	reqOther := httptest.NewRequest(http.MethodPost, "https://other.example.com/__sslcat_auth/webauthn/login/begin", nil)
	optsAnon, sessAnon, err := store.BeginLogin(reqOther, anonCfg, "")
	if err != nil || sessAnon == "" || optsAnon["challenge"] == nil {
		t.Fatalf("usernameless BeginLogin failed: err=%v sess=%q opts=%+v", err, sessAnon, optsAnon)
	}

	// Enroll page endpoint rejects mismatched host and renders page for matching host
	mgr := NewProxyAuthManager(log)
	mgr.SetWebAuthnStore(store)
	s := &Server{
		config:           &config.Config{},
		proxyAuthManager: mgr,
		log:              log.WithField("test", "site_webauthn"),
	}

	badHostReq := httptest.NewRequest(http.MethodGet, "https://wrong.example.com/__sslcat_auth/webauthn/enroll?token="+tok.Token, nil)
	badHostRec := httptest.NewRecorder()
	if !s.handleSiteAuthEndpoint(badHostRec, badHostReq) {
		t.Fatal("expected handleSiteAuthEndpoint to handle enroll path")
	}
	if badHostRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched host, got %d", badHostRec.Code)
	}

	goodHostReq := httptest.NewRequest(http.MethodGet, "https://w3.niuwoai.com/__sslcat_auth/webauthn/enroll?token="+tok.Token, nil)
	goodHostRec := httptest.NewRecorder()
	if !s.handleSiteAuthEndpoint(goodHostRec, goodHostReq) {
		t.Fatal("expected handleSiteAuthEndpoint to handle enroll path")
	}
	if goodHostRec.Code != http.StatusOK || !strings.Contains(goodHostRec.Body.String(), "绑定指纹 / Passkey") {
		t.Fatalf("expected enroll page 200, got code=%d", goodHostRec.Code)
	}

	// Register begin API works over JSON
	beginBody, _ := json.Marshal(map[string]string{"token": tok.Token, "device_name": "My Mac"})
	regBeginReq := httptest.NewRequest(http.MethodPost, "https://w3.niuwoai.com/__sslcat_auth/webauthn/register/begin", bytes.NewReader(beginBody))
	regBeginRec := httptest.NewRecorder()
	s.handleSiteAuthEndpoint(regBeginRec, regBeginReq)
	if regBeginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on register/begin, got %d body=%s", regBeginRec.Code, regBeginRec.Body.String())
	}

	// Delete credential works
	if err := store.DeleteCredential("w3.niuwoai.com", listW3[0].CredentialID); err != nil {
		t.Fatalf("delete credential: %v", err)
	}
	afterDelete, err := store.ListCredentials("w3.niuwoai.com")
	if err != nil || len(afterDelete) != 0 {
		t.Fatalf("expected 0 credentials after delete, got err=%v len=%d", err, len(afterDelete))
	}
}

func TestSiteAuthQuickSaveAPI(t *testing.T) {
	logger := logrus.New()
	configPath := filepath.Join(t.TempDir(), "sslcat.conf")
	if err := os.WriteFile(configPath, []byte("{}"), 0600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	cfg.Proxy.Rules = []config.ProxyRule{
		{
			Domain:              "imac.83d.me",
			Target:              "127.0.0.1",
			Port:                8080,
			Enabled:             true,
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(true),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthWebAuthnEnabled: false,
			AuthUsers:           []config.ProxyAuthUser{{Username: "admin", Password: "secret"}},
			AuthSessionTimeout:  3600,
			AuthCookieDomain:    "imac.83d.me",
		},
	}
	if err := cfg.Save(configPath); err != nil {
		t.Fatalf("save initial config: %v", err)
	}

	s := &Server{
		config:           cfg,
		log:              logrus.NewEntry(logger),
		sessionManager:   &SessionManager{log: logger},
		tokenStore:       security.NewTokenStore(filepath.Join(t.TempDir(), "tokens.json")),
		proxyAuthManager: NewProxyAuthManager(logger),
	}
	token, err := s.tokenStore.Generate(security.TokenRoleWrite, "site-auth-quick-save")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}

	// Switch to fingerprint-only without username
	payload, _ := json.Marshal(map[string]interface{}{
		"site_type":             "proxy",
		"domain":                "imac.83d.me",
		"auth_enabled":          true,
		"auth_require_username": false,
		"auth_password_enabled": false,
		"auth_webauthn_enabled": true,
		"auth_users":            []interface{}{},
		"auth_session_timeout":  3600,
		"auth_cookie_domain":    "imac.83d.me",
	})
	req := httptest.NewRequest(http.MethodPut, "/sslcat-panel/api/site-auth/config", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token.Token)
	rec := httptest.NewRecorder()
	s.handleAPISiteAuthConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Verify in-memory config and rendered login page
	authCfg := s.resolveSiteAuthConfigForHost("imac.83d.me")
	if authCfg == nil || authCfg.IsRequireUsername() || authCfg.IsPasswordEnabled() || !authCfg.IsWebAuthnEnabled() {
		t.Fatalf("unexpected resolved authCfg after quick save: %+v", authCfg)
	}
	loginRec := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodGet, "https://imac.83d.me/", nil)
	s.proxyAuthManager.ShowSiteLoginPage(loginRec, loginReq, authCfg, "")
	htmlBody := loginRec.Body.String()
	if strings.Contains(htmlBody, `name="username"`) || strings.Contains(htmlBody, `name="password"`) {
		t.Fatalf("fingerprint-only login page must not contain username/password inputs")
	}
	if !strings.Contains(htmlBody, "startWebAuthnLogin") {
		t.Fatalf("fingerprint-only login page must contain fingerprint login button")
	}

	// Verify on-disk config survives reload without losing explicit false flags
	reloaded, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("reload config from disk: %v", err)
	}
	reloadedAuth := reloaded.Proxy.Rules[0].AccessControlConfig()
	if reloadedAuth.IsRequireUsername() || reloadedAuth.IsPasswordEnabled() || !reloadedAuth.IsWebAuthnEnabled() {
		t.Fatalf("reloaded config lost explicit false flags: reqUser=%v pwd=%v webauthn=%v",
			reloadedAuth.IsRequireUsername(), reloadedAuth.IsPasswordEnabled(), reloadedAuth.IsWebAuthnEnabled())
	}

	// Non-existent site returns 404
	missingPayload, _ := json.Marshal(map[string]interface{}{
		"site_type":             "proxy",
		"domain":                "not-found.example.com",
		"auth_enabled":          true,
		"auth_require_username": false,
		"auth_password_enabled": false,
		"auth_webauthn_enabled": true,
	})
	missingReq := httptest.NewRequest(http.MethodPut, "/sslcat-panel/api/site-auth/config", bytes.NewReader(missingPayload))
	missingReq.Header.Set("Content-Type", "application/json")
	missingReq.Header.Set("Authorization", "Bearer "+token.Token)
	missingRec := httptest.NewRecorder()
	s.handleAPISiteAuthConfig(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing site, got %d", missingRec.Code)
	}
}
