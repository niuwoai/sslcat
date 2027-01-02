package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/xurenlu/sslcat/internal/config"
	"github.com/xurenlu/sslcat/internal/proxy"
	"github.com/xurenlu/sslcat/internal/security"
)

func parseHostPortFromURL(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url %q: %v", rawURL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port from %q: %v", rawURL, err)
	}
	return u.Hostname(), port
}

func newRoutingTestServer(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)
	pm := proxy.NewManager(cfg, nil, nil, nil, "test")
	return &Server{
		config:       cfg,
		proxyManager: pm,
		version:      "test",
		log:          logrus.NewEntry(logger),
	}
}

func newRawTestRequest(host, rawURI string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
	req.Host = host
	req.RequestURI = rawURI

	pathPart := rawURI
	queryPart := ""
	if idx := strings.IndexByte(rawURI, '?'); idx >= 0 {
		pathPart = rawURI[:idx]
		queryPart = rawURI[idx+1:]
	}
	decodedPath, err := url.PathUnescape(pathPart)
	if err != nil {
		decodedPath = pathPart
	}
	req.URL = &url.URL{
		Scheme:   "http",
		Host:     host,
		Path:     decodedPath,
		RawPath:  pathPart,
		RawQuery: queryPart,
	}
	if decodedPath == pathPart {
		req.URL.RawPath = ""
	}
	return req
}

func TestProxyMiddleware_ExactMCPWhitelist_Unmatched404AndHeaderPreservation(t *testing.T) {
	var mcpBackendHits int64
	var lastQuery, lastAuth, lastOrigin, lastMCPHeader string
	mcpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&mcpBackendHits, 1)
		lastQuery = r.URL.RawQuery
		lastAuth = r.Header.Get("Authorization")
		lastOrigin = r.Header.Get("Origin")
		lastMCPHeader = r.Header.Get("Mcp-Session-Id")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("mcp-ok"))
	}))
	defer mcpBackend.Close()
	mcpHost, mcpPort := parseHostPortFromURL(t, mcpBackend.URL)

	var wildcardHits int64
	wildcardBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&wildcardHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("wildcard-ok"))
	}))
	defer wildcardBackend.Close()
	wcHost, wcPort := parseHostPortFromURL(t, wildcardBackend.URL)

	var siblingHits int64
	siblingBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&siblingHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("sibling-ok"))
	}))
	defer siblingBackend.Close()
	sibHost, sibPort := parseHostPortFromURL(t, siblingBackend.URL)

	cfg := &config.Config{
		AdminPrefix: "/sslcat-panel",
		Server:      config.ServerConfig{Port: 443},
		SSL:         config.SSLConfig{Email: "admin@example.com"},
		Proxy: config.ProxyConfig{
			UnmatchedBehavior: "503", // 全局为 503，验证站点独立 404 不影响全局和其他站点
			Rules: []config.ProxyRule{
				{
					Domain:            "*.example.com",
					Target:            wcHost,
					Port:              wcPort,
					Enabled:           true,
					Backends:          []config.ProxyBackend{{ID: "wc", Host: wcHost, Port: wcPort, Weight: 1, Enabled: true}},
				},
				{
					Domain:            "mcp.example.com",
					Target:            mcpHost,
					Port:              mcpPort,
					Enabled:           true,
					PathPrefixes:      []string{"/mcp"},
					PathExact:         true,
					UnmatchedBehavior: "404",
					// 即使站点开启了访问控制，未命中路径也必须直接返回 404，不弹登录页
					AuthEnabled: true,
					AuthUsers:   []config.ProxyAuthUser{{Username: "u", Password: "p"}},
					AuthScope:   config.SiteAuthScopeProtectAll,
					AuthPublicPaths: []string{"=/mcp"},
					Backends:    []config.ProxyBackend{{ID: "mcp", Host: mcpHost, Port: mcpPort, Weight: 1, Enabled: true}},
				},
				{
					Domain:   "other.example.com",
					Target:   sibHost,
					Port:     sibPort,
					Enabled:  true,
					Backends: []config.ProxyBackend{{ID: "sib", Host: sibHost, Port: sibPort, Weight: 1, Enabled: true}},
				},
			},
		},
	}

	s := newRoutingTestServer(t, cfg)

	// 1. 允许：精确 /mcp 与 /mcp?x=1，保留查询参数、Authorization、Origin 与 MCP 协议头
	for _, tc := range []struct {
		rawURI    string
		wantQuery string
	}{
		{"/mcp", ""},
		{"/mcp?x=1&mode=stream", "x=1&mode=stream"},
	} {
		req := newRawTestRequest("mcp.example.com", tc.rawURI)
		req.Header.Set("Authorization", "Bearer tok-123")
		req.Header.Set("Origin", "https://client.example.com")
		req.Header.Set("Mcp-Session-Id", "sess-999")
		rec := httptest.NewRecorder()
		handled := s.proxyMiddleware(rec, req)
		if !handled || rec.Code != http.StatusOK {
			t.Fatalf("GET %s: handled=%v status=%d body=%s", tc.rawURI, handled, rec.Code, rec.Body.String())
		}
		if lastQuery != tc.wantQuery || lastAuth != "Bearer tok-123" || lastOrigin != "https://client.example.com" || lastMCPHeader != "sess-999" {
			t.Fatalf("GET %s headers/query mismatch: query=%q auth=%q origin=%q mcp=%q",
				tc.rawURI, lastQuery, lastAuth, lastOrigin, lastMCPHeader)
		}
	}
	if atomic.LoadInt64(&mcpBackendHits) != 2 {
		t.Fatalf("expected 2 backend hits, got %d", mcpBackendHits)
	}

	// 2. 拒绝：非精确路径与各类异常绕过路径必须直接返回 404，0 后端转发，不回落通配后端，不跳登录页
	deniedPaths := []string{
		"/",
		"/admin",
		"/api/status",
		"/mcp/",
		"/mcpfoo",
		"/mcp/admin",
		"/%2fmcp",
		"/mcp%2f",
		"/mcp%2fadmin",
		"/mcp%2Fadmin",
		"/./mcp",
		"/a/../mcp",
		"/mcp/.",
		"/%2e/mcp",
		"//mcp",
		"/mcp//",
		`/\mcp`,
		`/mcp\admin`,
		"/mcp%5cadmin",
	}
	for _, p := range deniedPaths {
		req := newRawTestRequest("mcp.example.com", p)
		rec := httptest.NewRecorder()
		handled := s.proxyMiddleware(rec, req)
		if !handled || rec.Code != http.StatusNotFound {
			t.Fatalf("DENIED path %q: expected 404, got handled=%v status=%d location=%q",
				p, handled, rec.Code, rec.Header().Get("Location"))
		}
	}
	if atomic.LoadInt64(&mcpBackendHits) != 2 {
		t.Fatalf("denied paths must NOT touch mcp backend: hits=%d", mcpBackendHits)
	}
	if atomic.LoadInt64(&wildcardHits) != 0 {
		t.Fatalf("denied paths must NOT fall through to wildcard backend: hits=%d", wildcardHits)
	}

	// 3. 验证其他站点与全局未匹配行为不受影响
	reqOther := newRawTestRequest("other.example.com", "/anything")
	recOther := httptest.NewRecorder()
	s.proxyMiddleware(recOther, reqOther)
	if recOther.Code != http.StatusOK || atomic.LoadInt64(&siblingHits) != 1 {
		t.Fatalf("sibling site affected: code=%d hits=%d", recOther.Code, siblingHits)
	}

	reqUnknown := newRawTestRequest("unknown.otherdomain.test", "/anything")
	recUnknown := httptest.NewRecorder()
	s.proxyMiddleware(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected global unmatched 503 for unknown host, got %d", recUnknown.Code)
	}
}

func TestProxyMiddleware_PathPrefixRulesAndSiteGatePriority(t *testing.T) {
	var defaultHits, subHits int64
	defaultBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&defaultHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("default"))
	}))
	defer defaultBackend.Close()
	defHost, defPort := parseHostPortFromURL(t, defaultBackend.URL)

	subBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&subHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("sub-v2"))
	}))
	defer subBackend.Close()
	subHost, subPort := parseHostPortFromURL(t, subBackend.URL)

	cfg := &config.Config{
		AdminPrefix: "/sslcat-panel",
		Proxy: config.ProxyConfig{
			UnmatchedBehavior: "503",
			Rules: []config.ProxyRule{
				{
					Domain:            "api.example.com",
					Target:            defHost,
					Port:              defPort,
					Enabled:           true,
					PathPrefixes:      []string{"/api/"},
					PathExact:         false,
					UnmatchedBehavior: "404",
					Backends:          []config.ProxyBackend{{ID: "def", Host: defHost, Port: defPort, Weight: 1, Enabled: true}},
					PathPrefixRules: []config.PathPrefixRule{
						{
							Name:     "v2",
							Enabled:  true,
							Prefixes: []string{"/api/v2/"},
							Exact:    false,
							Backends: []config.ProxyBackend{{ID: "sub", Host: subHost, Port: subPort, Weight: 1, Enabled: true}},
						},
						{
							Name:     "outside-gate",
							Enabled:  true,
							Prefixes: []string{"/internal/"},
							Exact:    false,
							Backends: []config.ProxyBackend{{ID: "sub", Host: subHost, Port: subPort, Weight: 1, Enabled: true}},
						},
					},
				},
			},
		},
	}

	s := newRoutingTestServer(t, cfg)

	// /api/v2/users 通过站点白名单并命中子路由 v2
	rec := httptest.NewRecorder()
	s.proxyMiddleware(rec, newRawTestRequest("api.example.com", "/api/v2/users"))
	if rec.Code != http.StatusOK || rec.Body.String() != "sub-v2" {
		t.Fatalf("expected sub-v2, got status=%d body=%q", rec.Code, rec.Body.String())
	}

	// /api/v1/users 通过站点白名单，未命中子路由，落到默认后端
	rec2 := httptest.NewRecorder()
	s.proxyMiddleware(rec2, newRawTestRequest("api.example.com", "/api/v1/users"))
	if rec2.Code != http.StatusOK || rec2.Body.String() != "default" {
		t.Fatalf("expected default, got status=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// /internal/secret 虽然配在子路由中，但未通过站点级 path_prefixes 白名单，必须直接 404！
	rec3 := httptest.NewRecorder()
	s.proxyMiddleware(rec3, newRawTestRequest("api.example.com", "/internal/secret"))
	if rec3.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for path outside site gate, got %d", rec3.Code)
	}
	if atomic.LoadInt64(&subHits) != 1 || atomic.LoadInt64(&defaultHits) != 1 {
		t.Fatalf("unexpected backend hit counts: sub=%d default=%d", subHits, defaultHits)
	}
}

func TestAPIProxyRule_PathWhitelistPersistenceAndValidation(t *testing.T) {
	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)
	cfgPath := filepath.Join(t.TempDir(), "sslcat.conf")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	cfg.Proxy.UnmatchedBehavior = "503"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save initial config: %v", err)
	}

	s := &Server{
		config:         cfg,
		proxyManager:   proxy.NewManager(cfg, nil, nil, nil, "test"),
		log:            logrus.NewEntry(logger),
		sessionManager: &SessionManager{log: logger},
		tokenStore:     security.NewTokenStore(filepath.Join(t.TempDir(), "tokens.json")),
		version:        "test",
	}
	tok, err := s.tokenStore.Generate(security.TokenRoleWrite, "proxy-path-test")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}

	// 1. POST 创建受限站点
	postPayload := map[string]interface{}{
		"domain":             "mcp.example.com",
		"enabled":            true,
		"ssl_only":           true,
		"path_prefixes":      []string{"/mcp"},
		"path_exact":         true,
		"unmatched_behavior": "404",
		"backends":           []map[string]interface{}{{"id": "b1", "host": "127.0.0.1", "port": 8080, "weight": 1, "enabled": true}},
	}
	body, _ := json.Marshal(postPayload)
	req := httptest.NewRequest(http.MethodPost, "/sslcat-panel/api/proxy/rule", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	rec := httptest.NewRecorder()
	s.handleAPIProxyRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /proxy/rule failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. GET 返回站点策略与全局回退策略
	getReq := httptest.NewRequest(http.MethodGet, "/sslcat-panel/api/proxy/rule?domain=mcp.example.com", nil)
	getReq.Header.Set("Authorization", "Bearer "+tok.Token)
	getRec := httptest.NewRecorder()
	s.handleAPIProxyRule(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /proxy/rule failed: status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var getResp struct {
		Success                    bool             `json:"success"`
		GlobalUnmatchedBehavior    string           `json:"global_unmatched_behavior"`
		EffectiveUnmatchedBehavior string           `json:"effective_unmatched_behavior"`
		Data                       config.ProxyRule `json:"data"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("unmarshal GET response: %v", err)
	}
	if !getResp.Success || getResp.GlobalUnmatchedBehavior != "503" || getResp.EffectiveUnmatchedBehavior != "404" ||
		len(getResp.Data.PathPrefixes) != 1 || !getResp.Data.PathExact {
		t.Fatalf("unexpected GET response: %+v", getResp)
	}

	// 3. PUT 省略 path_prefixes 保持不变；传入非法 path_prefixes 必须返回 400
	badPutBody := []byte(`{"domain":"mcp.example.com","enabled":true,"path_prefixes":["/mcp%2fbad"],"path_exact":true}`)
	badReq := httptest.NewRequest(http.MethodPut, "/sslcat-panel/api/proxy/rule?domain=mcp.example.com", bytes.NewReader(badPutBody))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Authorization", "Bearer "+tok.Token)
	badRec := httptest.NewRecorder()
	s.handleAPIProxyRule(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid path_prefixes on PUT, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 4. 磁盘持久化校验
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if len(reloaded.Proxy.Rules) != 1 || len(reloaded.Proxy.Rules[0].PathPrefixes) != 1 ||
		reloaded.Proxy.Rules[0].PathPrefixes[0] != "/mcp" || !reloaded.Proxy.Rules[0].PathExact ||
		reloaded.Proxy.Rules[0].UnmatchedBehavior != "404" {
		t.Fatalf("unexpected persisted rule: %+v", reloaded.Proxy.Rules)
	}
}
