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
	"time"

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
		if !cfg.IsRequireUsername() || !cfg.IsPasswordEnabled() || cfg.IsWebAuthnEnabled() || !cfg.IsSessionSliding() {
			t.Fatalf("unexpected effective flags: reqUser=%v pwd=%v webauthn=%v sliding=%v",
				cfg.IsRequireUsername(), cfg.IsPasswordEnabled(), cfg.IsWebAuthnEnabled(), cfg.IsSessionSliding())
		}
		if cfg.AuthSessionTimeout != config.DefaultSiteAuthSessionTimeout || cfg.AuthCookieDomain != "app.example.com" {
			t.Fatalf("defaults not applied: timeout=%d cookieDomain=%q", cfg.AuthSessionTimeout, cfg.AuthCookieDomain)
		}
	})

	t.Run("session timeout bounds validated", func(t *testing.T) {
		tooShort := &config.SiteAuthConfig{
			Domain:             "short.example.com",
			AuthEnabled:        true,
			AuthUsers:          []config.ProxyAuthUser{{Username: "alice", Password: "secret"}},
			AuthSessionTimeout: 30,
		}
		if err := tooShort.NormalizeAndValidate(); err == nil {
			t.Fatal("expected error for timeout below minimum")
		}

		tooLong := &config.SiteAuthConfig{
			Domain:             "long.example.com",
			AuthEnabled:        true,
			AuthUsers:          []config.ProxyAuthUser{{Username: "alice", Password: "secret"}},
			AuthSessionTimeout: config.MaxSiteAuthSessionTimeout + 1,
		}
		if err := tooLong.NormalizeAndValidate(); err == nil {
			t.Fatal("expected error for timeout above maximum")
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

func siteAuthTestHasWebAuthnLoginButton(htmlBody string) bool {
	rest := htmlBody
	for {
		idx := strings.Index(rest, "<button")
		if idx == -1 {
			return false
		}
		after := rest[idx+len("<button"):]
		if len(after) > 0 && (after[0] == '>' || after[0] == '/' || after[0] == ' ' || after[0] == '\t' || after[0] == '\n' || after[0] == '\r') {
			if end := strings.IndexByte(after, '>'); end != -1 {
				tag := after[:end]
				if siteAuthTestButtonTagHasAttr(tag, "id", "webauthn-btn") &&
					siteAuthTestButtonTagHasAttr(tag, "onclick", "startWebAuthnLogin()") &&
					siteAuthTestButtonTagHasAttr(tag, "type", "button") {
					return true
				}
			}
		}
		rest = after
	}
}

func siteAuthTestButtonTagHasAttr(attrs, name, value string) bool {
	for i := 0; i < len(attrs); {
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\n' || attrs[i] == '\r' || attrs[i] == '/') {
			i++
		}
		if i >= len(attrs) {
			return false
		}
		start := i
		for i < len(attrs) && attrs[i] != '=' && attrs[i] != ' ' && attrs[i] != '\t' && attrs[i] != '\n' && attrs[i] != '\r' && attrs[i] != '/' {
			i++
		}
		attrName := attrs[start:i]
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\n' || attrs[i] == '\r') {
			i++
		}
		if i >= len(attrs) || attrs[i] != '=' {
			continue
		}
		i++
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\n' || attrs[i] == '\r') {
			i++
		}
		if i >= len(attrs) {
			return false
		}
		var attrValue string
		if attrs[i] == '"' || attrs[i] == '\'' {
			quote := attrs[i]
			i++
			valStart := i
			for i < len(attrs) && attrs[i] != quote {
				i++
			}
			if i >= len(attrs) {
				return false
			}
			attrValue = attrs[valStart:i]
			i++
		} else {
			valStart := i
			for i < len(attrs) && attrs[i] != ' ' && attrs[i] != '\t' && attrs[i] != '\n' && attrs[i] != '\r' && attrs[i] != '/' {
				i++
			}
			attrValue = attrs[valStart:i]
		}
		if strings.EqualFold(attrName, name) && attrValue == value {
			return true
		}
	}
	return false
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
		if !siteAuthTestHasWebAuthnLoginButton(body) {
			t.Fatal("expected actual WebAuthn login button with id=\"webauthn-btn\", onclick=\"startWebAuthnLogin()\", and type=\"button\"")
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
		if !siteAuthTestHasWebAuthnLoginButton(body) {
			t.Fatal("expected actual WebAuthn login button with id=\"webauthn-btn\", onclick=\"startWebAuthnLogin()\", and type=\"button\"")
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

	// Switch to fingerprint-only without username, custom timeout & sliding flag
	payload, _ := json.Marshal(map[string]interface{}{
		"site_type":             "proxy",
		"domain":                "imac.83d.me",
		"auth_enabled":          true,
		"auth_require_username": false,
		"auth_password_enabled": false,
		"auth_webauthn_enabled": true,
		"auth_users":            []interface{}{},
		"auth_session_timeout":  7200,
		"auth_session_sliding":  false,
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
	if reloadedAuth.IsRequireUsername() || reloadedAuth.IsPasswordEnabled() || !reloadedAuth.IsWebAuthnEnabled() || reloadedAuth.IsSessionSliding() {
		t.Fatalf("reloaded config lost explicit false flags: reqUser=%v pwd=%v webauthn=%v sliding=%v",
			reloadedAuth.IsRequireUsername(), reloadedAuth.IsPasswordEnabled(), reloadedAuth.IsWebAuthnEnabled(), reloadedAuth.IsSessionSliding())
	}
	if reloadedAuth.AuthSessionTimeout != 7200 {
		t.Fatalf("expected reloaded timeout=7200, got %d", reloadedAuth.AuthSessionTimeout)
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

func TestSiteAuthSlidingSessionRenewalAndFixedExpiry(t *testing.T) {
	baseTime := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	currentTime := baseTime

	mgr := NewProxyAuthManager(logrus.New())
	mgr.nowFunc = func() time.Time { return currentTime }

	t.Run("sliding session extends expiry and refreshes cookie on activity", func(t *testing.T) {
		currentTime = baseTime
		authCfg := &config.SiteAuthConfig{
			Domain:             "sliding.example.com",
			AuthEnabled:        true,
			AuthSessionTimeout: 3600, // 1 hour
			AuthSessionSliding: config.BoolPtr(true),
			AuthCookieDomain:   "sliding.example.com",
		}

		loginRec := httptest.NewRecorder()
		loginReq := httptest.NewRequest(http.MethodPost, "https://sliding.example.com/", nil)
		sess := mgr.CreateSiteSession(loginRec, loginReq, authCfg, "alice")
		cookies := loginRec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].MaxAge != 3600 {
			t.Fatalf("expected initial cookie with MaxAge=3600, got %+v", cookies)
		}
		sessionCookie := cookies[0]

		// T + 10s: valid, server expiry extended, but cookie refresh is throttled
		currentTime = baseTime.Add(10 * time.Second)
		req1 := httptest.NewRequest(http.MethodGet, "https://sliding.example.com/a", nil)
		req1.AddCookie(sessionCookie)
		rec1 := httptest.NewRecorder()
		if !mgr.CheckAndRefreshSiteAuth(rec1, req1, authCfg) {
			t.Fatal("expected request at T+10s to pass")
		}
		if len(rec1.Result().Cookies()) != 0 {
			t.Fatalf("expected throttled cookie refresh at T+10s, got %+v", rec1.Result().Cookies())
		}

		// T + 50m: valid, expiry extended to T+110m AND Set-Cookie refreshed
		currentTime = baseTime.Add(50 * time.Minute)
		req2 := httptest.NewRequest(http.MethodGet, "https://sliding.example.com/b", nil)
		req2.AddCookie(sessionCookie)
		rec2 := httptest.NewRecorder()
		if !mgr.CheckAndRefreshSiteAuth(rec2, req2, authCfg) {
			t.Fatal("expected request at T+50m to pass")
		}
		refreshedCookies := rec2.Result().Cookies()
		if len(refreshedCookies) != 1 || refreshedCookies[0].MaxAge != 3600 {
			t.Fatalf("expected refreshed cookie at T+50m with MaxAge=3600, got %+v", refreshedCookies)
		}
		expectedExpiry := currentTime.Add(time.Hour)
		if !sess.ExpiresAt.Equal(expectedExpiry) {
			t.Fatalf("expected session ExpiresAt=%v, got %v", expectedExpiry, sess.ExpiresAt)
		}

		// T + 105m (45m past original 1h expiry, 55m since last request): still valid!
		currentTime = baseTime.Add(105 * time.Minute)
		req3 := httptest.NewRequest(http.MethodGet, "https://sliding.example.com/c", nil)
		req3.AddCookie(refreshedCookies[0])
		rec3 := httptest.NewRecorder()
		if !mgr.CheckAndRefreshSiteAuth(rec3, req3, authCfg) {
			t.Fatal("expected request at T+105m to remain valid due to sliding renewal")
		}
		if len(rec3.Result().Cookies()) != 1 {
			t.Fatal("expected Set-Cookie refresh at T+105m")
		}

		// Admin updates timeout to 24h while session is active -> next request refreshes immediately
		authCfg.AuthSessionTimeout = 86400
		currentTime = baseTime.Add(105*time.Minute + 5*time.Second)
		req4 := httptest.NewRequest(http.MethodGet, "https://sliding.example.com/d", nil)
		req4.AddCookie(refreshedCookies[0])
		rec4 := httptest.NewRecorder()
		if !mgr.CheckAndRefreshSiteAuth(rec4, req4, authCfg) {
			t.Fatal("expected request after timeout config change to pass")
		}
		updatedCookies := rec4.Result().Cookies()
		if len(updatedCookies) != 1 || updatedCookies[0].MaxAge != 86400 {
			t.Fatalf("expected immediate cookie refresh with new MaxAge=86400, got %+v", updatedCookies)
		}

		// Idle for > 24h -> session expires
		currentTime = currentTime.Add(24*time.Hour + time.Second)
		req5 := httptest.NewRequest(http.MethodGet, "https://sliding.example.com/e", nil)
		req5.AddCookie(updatedCookies[0])
		rec5 := httptest.NewRecorder()
		if mgr.CheckAndRefreshSiteAuth(rec5, req5, authCfg) {
			t.Fatal("expected session to expire after exceeding idle timeout")
		}
	})

	t.Run("non-sliding session expires at fixed deadline", func(t *testing.T) {
		currentTime = baseTime
		authCfg := &config.SiteAuthConfig{
			Domain:             "fixed.example.com",
			AuthEnabled:        true,
			AuthSessionTimeout: 3600,
			AuthSessionSliding: config.BoolPtr(false),
			AuthCookieDomain:   "fixed.example.com",
		}

		loginRec := httptest.NewRecorder()
		loginReq := httptest.NewRequest(http.MethodPost, "https://fixed.example.com/", nil)
		mgr.CreateSiteSession(loginRec, loginReq, authCfg, "bob")
		sessionCookie := loginRec.Result().Cookies()[0]

		// Active at T + 50m -> allowed, but NO cookie refresh
		currentTime = baseTime.Add(50 * time.Minute)
		req1 := httptest.NewRequest(http.MethodGet, "https://fixed.example.com/a", nil)
		req1.AddCookie(sessionCookie)
		rec1 := httptest.NewRecorder()
		if !mgr.CheckAndRefreshSiteAuth(rec1, req1, authCfg) {
			t.Fatal("expected request at T+50m to pass")
		}
		if len(rec1.Result().Cookies()) != 0 {
			t.Fatalf("non-sliding session must not refresh cookie, got %+v", rec1.Result().Cookies())
		}

		// T + 61m -> expired even though user was active 11m ago
		currentTime = baseTime.Add(61 * time.Minute)
		req2 := httptest.NewRequest(http.MethodGet, "https://fixed.example.com/b", nil)
		req2.AddCookie(sessionCookie)
		rec2 := httptest.NewRecorder()
		if mgr.CheckAndRefreshSiteAuth(rec2, req2, authCfg) {
			t.Fatal("expected fixed-expiry session to expire at T+61m")
		}
	})

	t.Run("sessions persist across manager restarts", func(t *testing.T) {
		currentTime = baseTime
		storagePath := filepath.Join(t.TempDir(), "proxy_auth_sessions.json")
		authCfg := &config.SiteAuthConfig{
			Domain:             "persist.example.com",
			AuthEnabled:        true,
			AuthSessionTimeout: 86400,
			AuthSessionSliding: config.BoolPtr(true),
			AuthCookieDomain:   "persist.example.com",
		}

		mgr1 := NewProxyAuthManager(logrus.New())
		mgr1.nowFunc = func() time.Time { return currentTime }
		mgr1.SetStoragePath(storagePath)

		loginRec := httptest.NewRecorder()
		loginReq := httptest.NewRequest(http.MethodPost, "https://persist.example.com/", nil)
		mgr1.CreateSiteSession(loginRec, loginReq, authCfg, "carol")
		sessionCookie := loginRec.Result().Cookies()[0]

		// Simulate restart 2 hours later
		currentTime = baseTime.Add(2 * time.Hour)
		mgr2 := NewProxyAuthManager(logrus.New())
		mgr2.nowFunc = func() time.Time { return currentTime }
		mgr2.SetStoragePath(storagePath)

		req := httptest.NewRequest(http.MethodGet, "https://persist.example.com/dashboard", nil)
		req.AddCookie(sessionCookie)
		rec := httptest.NewRecorder()
		if !mgr2.CheckAndRefreshSiteAuth(rec, req, authCfg) {
			t.Fatal("expected persisted session to remain valid after restart")
		}
		if len(rec.Result().Cookies()) != 1 || rec.Result().Cookies()[0].MaxAge != 86400 {
			t.Fatalf("expected first request after restart to refresh cookie, got %+v", rec.Result().Cookies())
		}
	})
}

func TestSiteAuthPublicPaths(t *testing.T) {
	t.Run("normalize and validate public paths", func(t *testing.T) {
		got, err := config.NormalizeAuthPublicPaths([]string{
			" /mcp ",
			"/mcp/",
			"/api/public/",
			"=/health",
			"=/",
			"",
			"/api/public",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"/mcp", "/api/public", "=/health", "=/"}
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("index %d: got %q, want %q", i, got[i], want[i])
			}
		}

		invalidCases := []string{
			"/",
			"///",
			"mcp",
			"/mcp/../admin",
			"/mcp/%2e%2e/admin",
			"/mcp/%2fsecret",
			"/mcp\\admin",
			"/mcp?token=1",
			"/mcp#frag",
			"/__sslcat_auth",
			"/__sslcat_auth/logout",
			"=/__sslcat_auth/logout",
		}
		for _, bad := range invalidCases {
			if _, err := config.NormalizeAuthPublicPath(bad); err == nil {
				t.Errorf("expected error for invalid public path %q, got nil", bad)
			}
		}
	})

	t.Run("segment boundary, exact match, and traversal hardening", func(t *testing.T) {
		mgr := NewProxyAuthManager(logrus.New())
		authCfg := &config.SiteAuthConfig{
			Domain:              "mem0.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthUsers:           []config.ProxyAuthUser{{Password: "secret"}},
			AuthPublicPaths:     []string{"/mcp", "=/health"},
		}
		if err := authCfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("NormalizeAndValidate failed: %v", err)
		}

		allowed := []string{
			"/mcp",
			"/mcp/",
			"/mcp/v1/tools",
			"/mcp/foo%20bar",
			"/health",
		}
		for _, target := range allowed {
			req := httptest.NewRequest(http.MethodPost, "https://mem0.example.com"+target, nil)
			rec := httptest.NewRecorder()
			if !mgr.CheckAndRefreshSiteAuth(rec, req, authCfg) {
				t.Errorf("expected public path %q to bypass auth", target)
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Errorf("public path %q should not set cookies", target)
			}
		}

		blocked := []struct {
			name       string
			urlPath    string
			rawPath    string
			requestURI string
		}{
			{name: "root", urlPath: "/"},
			{name: "admin", urlPath: "/admin"},
			{name: "prefix boundary hyphen", urlPath: "/mcp-admin"},
			{name: "prefix boundary underscore", urlPath: "/mcp_secret"},
			{name: "exact rule subpath", urlPath: "/health/debug"},
			{name: "dotdot traversal in path", urlPath: "/mcp/../admin"},
			{name: "encoded dotdot in rawPath", urlPath: "/mcp/admin", rawPath: "/mcp/%2e%2e/admin"},
			{name: "encoded slash in rawPath", urlPath: "/mcp/admin", rawPath: "/mcp%2fadmin"},
			{name: "backslash in rawPath", urlPath: "/mcp/admin", rawPath: `/mcp\..\admin`},
			{name: "dotdot in RequestURI", urlPath: "/mcp", requestURI: "/mcp/../admin"},
			{name: "reserved auth path", urlPath: "/__sslcat_auth/logout"},
		}
		for _, tc := range blocked {
			req := httptest.NewRequest(http.MethodGet, "https://mem0.example.com/", nil)
			req.URL.Path = tc.urlPath
			req.URL.RawPath = tc.rawPath
			if tc.requestURI != "" {
				req.RequestURI = tc.requestURI
			} else if tc.rawPath != "" {
				req.RequestURI = tc.rawPath
			} else {
				req.RequestURI = tc.urlPath
			}
			rec := httptest.NewRecorder()
			if mgr.CheckAndRefreshSiteAuth(rec, req, authCfg) {
				t.Errorf("case %q (%s) must NOT bypass auth", tc.name, tc.urlPath)
			}
		}
	})

	t.Run("exact root rule only allows homepage", func(t *testing.T) {
		mgr := NewProxyAuthManager(logrus.New())
		authCfg := &config.SiteAuthConfig{
			Domain:              "home.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthUsers:           []config.ProxyAuthUser{{Password: "secret"}},
			AuthPublicPaths:     []string{"=/"},
		}
		if err := authCfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("NormalizeAndValidate failed: %v", err)
		}

		reqRoot := httptest.NewRequest(http.MethodGet, "https://home.example.com/", nil)
		if !mgr.CheckSiteAuth(reqRoot, authCfg) {
			t.Fatal("expected =/ to allow /")
		}
		reqAdmin := httptest.NewRequest(http.MethodGet, "https://home.example.com/admin", nil)
		if mgr.CheckSiteAuth(reqAdmin, authCfg) {
			t.Fatal("expected =/ to block /admin")
		}
	})

	t.Run("quick-save API persists auth_public_paths", func(t *testing.T) {
		logger := logrus.New()
		cfgPath := filepath.Join(t.TempDir(), "sslcat.conf")
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("load initial config: %v", err)
		}
		cfg.Proxy.Rules = []config.ProxyRule{
			{
				Domain:      "mem0.example.com",
				Target:      "127.0.0.1",
				Port:        18765,
				Enabled:     true,
				AuthEnabled: true,
			},
		}
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatalf("save initial config: %v", err)
		}

		srv := &Server{
			config:           cfg,
			log:              logrus.NewEntry(logger),
			sessionManager:   &SessionManager{log: logger},
			tokenStore:       security.NewTokenStore(filepath.Join(t.TempDir(), "tokens.json")),
			proxyAuthManager: NewProxyAuthManager(logger),
		}
		tok, err := srv.tokenStore.Generate(security.TokenRoleWrite, "site-auth-public-paths")
		if err != nil {
			t.Fatalf("generate token: %v", err)
		}

		payload := map[string]interface{}{
			"site_type":             "proxy",
			"domain":                "mem0.example.com",
			"auth_enabled":          true,
			"auth_require_username": false,
			"auth_password_enabled": true,
			"auth_webauthn_enabled": false,
			"auth_users":            []map[string]string{{"username": "", "password": "secret"}},
			"auth_session_timeout":  3600,
			"auth_session_sliding":  true,
			"auth_public_paths":     []string{"/mcp/", "=/health"},
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPut, "/sslcat-panel/api/site-auth/config", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		rec := httptest.NewRecorder()

		srv.handleAPISiteAuthConfig(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}

		reloaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("reload config failed: %v", err)
		}
		got := reloaded.Proxy.Rules[0].AuthPublicPaths
		if len(got) != 2 || got[0] != "/mcp" || got[1] != "=/health" {
			t.Fatalf("unexpected persisted auth_public_paths: %v", got)
		}
	})

	t.Run("protect_paths scope protects only matching paths with fail-closed traversal guard", func(t *testing.T) {
		mgr := NewProxyAuthManager(logrus.New())

		// Empty protected paths must fail validation
		emptyCfg := &config.SiteAuthConfig{
			Domain:              "blog.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthUsers:           []config.ProxyAuthUser{{Password: "secret"}},
			AuthScope:           config.SiteAuthScopeProtectPaths,
		}
		if err := emptyCfg.NormalizeAndValidate(); err == nil {
			t.Fatal("expected error when protect_paths has empty auth_protected_paths")
		}

		// Bare "/" must fail validation in protect_paths mode
		rootCfg := &config.SiteAuthConfig{
			Domain:              "blog.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthUsers:           []config.ProxyAuthUser{{Password: "secret"}},
			AuthScope:           config.SiteAuthScopeProtectPaths,
			AuthProtectedPaths:  []string{"/"},
		}
		if err := rootCfg.NormalizeAndValidate(); err == nil {
			t.Fatal("expected error when protect_paths includes bare /")
		}

		authCfg := &config.SiteAuthConfig{
			Domain:              "blog.example.com",
			AuthEnabled:         true,
			AuthRequireUsername: config.BoolPtr(false),
			AuthPasswordEnabled: config.BoolPtr(true),
			AuthUsers:           []config.ProxyAuthUser{{Password: "secret"}},
			AuthScope:           config.SiteAuthScopeProtectPaths,
			AuthProtectedPaths:  []string{"/admin/", "=/metrics"},
		}
		if err := authCfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("NormalizeAndValidate failed: %v", err)
		}

		// Public by default
		publicCases := []string{
			"/",
			"/posts/hello",
			"/admin-public",
			"/metrics/health",
		}
		for _, target := range publicCases {
			req := httptest.NewRequest(http.MethodGet, "https://blog.example.com"+target, nil)
			rec := httptest.NewRecorder()
			if !mgr.CheckAndRefreshSiteAuth(rec, req, authCfg) {
				t.Errorf("expected %q to be publicly accessible in protect_paths mode", target)
			}
		}

		// Protected paths + traversal attacks MUST require auth
		protectedCases := []struct {
			name       string
			urlPath    string
			rawPath    string
			requestURI string
		}{
			{name: "exact /admin", urlPath: "/admin"},
			{name: "subpath /admin/users", urlPath: "/admin/users"},
			{name: "exact =/metrics", urlPath: "/metrics"},
			{name: "traversal /public/../admin", urlPath: "/public/../admin"},
			{name: "encoded traversal /public/%2e%2e/admin", urlPath: "/public/admin", rawPath: "/public/%2e%2e/admin"},
			{name: "encoded slash /%61dmin%2fusers", urlPath: "/admin/users", rawPath: "/admin%2fusers"},
			{name: "raw RequestURI traversal", urlPath: "/public", requestURI: "/public/../admin"},
		}
		for _, tc := range protectedCases {
			req := httptest.NewRequest(http.MethodGet, "https://blog.example.com/", nil)
			req.URL.Path = tc.urlPath
			req.URL.RawPath = tc.rawPath
			if tc.requestURI != "" {
				req.RequestURI = tc.requestURI
			} else if tc.rawPath != "" {
				req.RequestURI = tc.rawPath
			} else {
				req.RequestURI = tc.urlPath
			}
			rec := httptest.NewRecorder()
			if mgr.CheckAndRefreshSiteAuth(rec, req, authCfg) {
				t.Errorf("case %q (%s) must REQUIRE auth in protect_paths mode", tc.name, tc.urlPath)
			}
		}

		// Valid session cookie unlocks protected path /admin/users
		loginRec := httptest.NewRecorder()
		loginReq := httptest.NewRequest(http.MethodPost, "https://blog.example.com/admin", nil)
		mgr.CreateSiteSession(loginRec, loginReq, authCfg, "password_user")
		cookie := loginRec.Result().Cookies()[0]

		authedReq := httptest.NewRequest(http.MethodGet, "https://blog.example.com/admin/users", nil)
		authedReq.AddCookie(cookie)
		if !mgr.CheckSiteAuth(authedReq, authCfg) {
			t.Fatal("expected valid session cookie to access protected path /admin/users")
		}
	})

	t.Run("quick-save API persists protect_paths scope", func(t *testing.T) {
		logger := logrus.New()
		cfgPath := filepath.Join(t.TempDir(), "sslcat.conf")
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("load initial config: %v", err)
		}
		cfg.Proxy.Rules = []config.ProxyRule{
			{
				Domain:      "blog.example.com",
				Target:      "127.0.0.1",
				Port:        8080,
				Enabled:     true,
				AuthEnabled: false,
			},
		}
		if err := cfg.Save(cfgPath); err != nil {
			t.Fatalf("save initial config: %v", err)
		}

		srv := &Server{
			config:           cfg,
			log:              logrus.NewEntry(logger),
			sessionManager:   &SessionManager{log: logger},
			tokenStore:       security.NewTokenStore(filepath.Join(t.TempDir(), "tokens.json")),
			proxyAuthManager: NewProxyAuthManager(logger),
		}
		tok, err := srv.tokenStore.Generate(security.TokenRoleWrite, "site-auth-protect-paths")
		if err != nil {
			t.Fatalf("generate token: %v", err)
		}

		payload := map[string]interface{}{
			"site_type":             "proxy",
			"domain":                "blog.example.com",
			"auth_enabled":          true,
			"auth_require_username": false,
			"auth_password_enabled": true,
			"auth_webauthn_enabled": false,
			"auth_users":            []map[string]string{{"username": "", "password": "secret"}},
			"auth_session_timeout":  3600,
			"auth_session_sliding":  true,
			"auth_scope":            "protect_paths",
			"auth_protected_paths":  []string{"/admin/", "=/metrics"},
		}
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPut, "/sslcat-panel/api/site-auth/config", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		rec := httptest.NewRecorder()

		srv.handleAPISiteAuthConfig(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}

		reloaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("reload config failed: %v", err)
		}
		rule := reloaded.Proxy.Rules[0]
		if rule.AuthScope != config.SiteAuthScopeProtectPaths {
			t.Fatalf("expected auth_scope=%q, got %q", config.SiteAuthScopeProtectPaths, rule.AuthScope)
		}
		if len(rule.AuthProtectedPaths) != 2 || rule.AuthProtectedPaths[0] != "/admin" || rule.AuthProtectedPaths[1] != "=/metrics" {
			t.Fatalf("unexpected persisted auth_protected_paths: %v", rule.AuthProtectedPaths)
		}
	})
}
