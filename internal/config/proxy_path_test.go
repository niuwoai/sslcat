package config

import (
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
)

func TestValidateProxyPathPrefix(t *testing.T) {
	valid := []string{"/", "/mcp", "/api/v1/", "/api/v1/items", "/v2_test-1.0"}
	for _, p := range valid {
		got, err := ValidateProxyPathPrefix(p)
		if err != nil {
			t.Errorf("expected valid prefix %q, got error: %v", p, err)
		}
		if got != p {
			t.Errorf("expected %q preserved, got %q", p, got)
		}
	}

	invalid := []string{
		"",
		"   ",
		"mcp",
		"/mcp?x=1",
		"/mcp#frag",
		"/mcp/ space",
		"//mcp",
		"/mcp//",
		"/./mcp",
		"/mcp/.",
		"/a/../mcp",
		"/mcp/..",
		`/mcp\admin`,
		"/mcp%2fadmin",
		"/mcp%2Fadmin",
		"/%2e/mcp",
		"/mcp%5cadmin",
		"/mcp%00",
	}
	for _, p := range invalid {
		if _, err := ValidateProxyPathPrefix(p); err == nil {
			t.Errorf("expected invalid prefix %q to fail validation", p)
		}
	}
}

func TestNormalizeProxyPathPrefixes_RejectsBlankEntries(t *testing.T) {
	if _, err := NormalizeProxyPathPrefixes([]string{""}); err == nil {
		t.Fatal("expected blank entry to fail")
	}
	if _, err := NormalizeProxyPathPrefixes([]string{"/mcp", "  "}); err == nil {
		t.Fatal("expected trailing blank entry to fail")
	}
	got, err := NormalizeProxyPathPrefixes([]string{"/mcp", "/mcp", "/health"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0] != "/mcp" || got[1] != "/health" {
		t.Fatalf("unexpected dedup result: %v", got)
	}
}

func makeRawHTTPRequest(rawURI, parsedPath, rawPath string) *http.Request {
	u := &url.URL{
		Path:    parsedPath,
		RawPath: rawPath,
	}
	if idx := len(rawURI); idx > 0 {
		for i := 0; i < len(rawURI); i++ {
			if rawURI[i] == '?' {
				u.RawQuery = rawURI[i+1:]
				break
			}
		}
	}
	return &http.Request{
		Method:     http.MethodGet,
		URL:        u,
		RequestURI: rawURI,
	}
}

func TestProxyRule_MatchesRequest_ExactAndBypassHardening(t *testing.T) {
	rule := &ProxyRule{
		Domain:       "mcp.example.com",
		Enabled:      true,
		PathPrefixes: []string{"/mcp"},
		PathExact:    true,
	}

	// 允许路径
	allowed := []*http.Request{
		makeRawHTTPRequest("/mcp", "/mcp", ""),
		makeRawHTTPRequest("/mcp?x=1&y=2", "/mcp", ""),
	}
	for _, req := range allowed {
		if !rule.MatchesRequest(req) {
			t.Errorf("expected request %q to match exact /mcp", req.RequestURI)
		}
	}

	// 拒绝路径（含普通不匹配 + 编码斜杠/点段/反斜杠/重复斜杠绕过尝试）
	denied := []*http.Request{
		makeRawHTTPRequest("/", "/", ""),
		makeRawHTTPRequest("/admin", "/admin", ""),
		makeRawHTTPRequest("/api/status", "/api/status", ""),
		makeRawHTTPRequest("/mcp/", "/mcp/", ""),
		makeRawHTTPRequest("/mcpfoo", "/mcpfoo", ""),
		makeRawHTTPRequest("/mcp/admin", "/mcp/admin", ""),
		makeRawHTTPRequest("/%2fmcp", "/mcp", "/%2fmcp"),
		makeRawHTTPRequest("/mcp%2f", "/mcp/", "/mcp%2f"),
		makeRawHTTPRequest("/mcp%2fadmin", "/mcp/admin", "/mcp%2fadmin"),
		makeRawHTTPRequest("/mcp%2Fadmin", "/mcp/admin", "/mcp%2Fadmin"),
		makeRawHTTPRequest("/./mcp", "/mcp", ""),
		makeRawHTTPRequest("/a/../mcp", "/mcp", ""),
		makeRawHTTPRequest("/mcp/.", "/mcp", ""),
		makeRawHTTPRequest("/%2e/mcp", "/mcp", "/%2e/mcp"),
		makeRawHTTPRequest("//mcp", "/mcp", ""),
		makeRawHTTPRequest("/mcp//", "/mcp/", ""),
		makeRawHTTPRequest(`/\mcp`, `/\mcp`, ""),
		makeRawHTTPRequest(`/mcp\admin`, `/mcp\admin`, ""),
		makeRawHTTPRequest("/mcp%5cadmin", "/mcp\\admin", "/mcp%5cadmin"),
		makeRawHTTPRequest("/mcp%00", "/mcp\x00", "/mcp%00"),
	}
	for _, req := range denied {
		if rule.MatchesRequest(req) {
			t.Errorf("expected request %q (path=%q rawPath=%q) to be DENIED", req.RequestURI, req.URL.Path, req.URL.RawPath)
		}
	}
}

func TestProxyRule_MatchPathPrefixRuleRequest_Priority(t *testing.T) {
	rule := &ProxyRule{
		Domain:  "api.example.com",
		Enabled: true,
		PathPrefixRules: []PathPrefixRule{
			{Name: "api-prefix", Enabled: true, Prefixes: []string{"/api"}, Exact: false},
			{Name: "api-v2-prefix", Enabled: true, Prefixes: []string{"/api/v2"}, Exact: false},
			{Name: "api-v2-exact", Enabled: true, Prefixes: []string{"/api/v2"}, Exact: true},
			{Name: "disabled-rule", Enabled: false, Prefixes: []string{"/api/v2/secret"}, Exact: true},
		},
	}

	// 同长度时精确匹配优先于前缀匹配
	matched, _ := rule.MatchPathPrefixRuleRequest(makeRawHTTPRequest("/api/v2", "/api/v2", ""))
	if matched == nil || matched.Name != "api-v2-exact" {
		t.Fatalf("expected api-v2-exact, got %+v", matched)
	}

	// 最长前缀优先
	matched, _ = rule.MatchPathPrefixRuleRequest(makeRawHTTPRequest("/api/v2/items", "/api/v2/items", ""))
	if matched == nil || matched.Name != "api-v2-prefix" {
		t.Fatalf("expected api-v2-prefix, got %+v", matched)
	}

	// 禁用规则不命中，回落到最长已启用前缀
	matched, _ = rule.MatchPathPrefixRuleRequest(makeRawHTTPRequest("/api/v2/secret", "/api/v2/secret", ""))
	if matched == nil || matched.Name != "api-v2-prefix" {
		t.Fatalf("expected api-v2-prefix for disabled exact rule path, got %+v", matched)
	}

	// 异常路径一律不命中子路由
	matched, _ = rule.MatchPathPrefixRuleRequest(makeRawHTTPRequest("//api/v2", "/api/v2", ""))
	if matched != nil {
		t.Fatalf("expected anomalous path //api/v2 not to match any sub-route, got %+v", matched)
	}
}

func TestConfig_GetProxyRule_ExactOverWildcard(t *testing.T) {
	cfg := &Config{
		Proxy: ProxyConfig{
			Rules: []ProxyRule{
				{Domain: "*.example.com", Enabled: true, Target: "127.0.0.1", Port: 9001},
				{Domain: "*.sub.example.com", Enabled: true, Target: "127.0.0.1", Port: 9002},
				{Domain: "mcp.example.com", Enabled: true, Target: "127.0.0.1", Port: 9003, PathPrefixes: []string{"/mcp"}, PathExact: true},
			},
		},
	}

	if got := cfg.GetProxyRule("MCP.EXAMPLE.COM"); got == nil || got.Domain != "mcp.example.com" {
		t.Fatalf("expected exact rule mcp.example.com, got %+v", got)
	}
	if got := cfg.GetProxyRule("a.sub.example.com"); got == nil || got.Domain != "*.sub.example.com" {
		t.Fatalf("expected longest wildcard *.sub.example.com, got %+v", got)
	}
	if got := cfg.GetProxyRule("other.example.com"); got == nil || got.Domain != "*.example.com" {
		t.Fatalf("expected wildcard *.example.com, got %+v", got)
	}
	if got := cfg.GetProxyRule("example.com"); got != nil {
		t.Fatalf("expected bare domain not to match *.example.com, got %+v", got)
	}
}

func TestProxyRule_ValidateAndPersistRoundTrip(t *testing.T) {
	// path_exact=true 但 path_prefixes 为空必须报错
	bad := ProxyRule{Domain: "a.example.com", Target: "127.0.0.1", Port: 8080, PathExact: true}
	if err := bad.ValidatePathPolicy(); err == nil {
		t.Fatal("expected error for path_exact=true with empty path_prefixes")
	}

	// 无效 unmatched_behavior 必须报错
	bad2 := ProxyRule{Domain: "a.example.com", Target: "127.0.0.1", Port: 8080, UnmatchedBehavior: "418"}
	if err := bad2.ValidatePathPolicy(); err == nil {
		t.Fatal("expected error for invalid unmatched_behavior")
	}

	// 持久化并重新加载验证
	cfgPath := filepath.Join(t.TempDir(), "sslcat.conf")
	cfg := getDefaultConfig()
	cfg.Proxy.UnmatchedBehavior = "503"
	cfg.Proxy.Rules = []ProxyRule{
		{
			Domain:            "mcp.example.com",
			Target:            "127.0.0.1",
			Port:              8080,
			Enabled:           true,
			PathPrefixes:      []string{"/mcp"},
			PathExact:         true,
			UnmatchedBehavior: "404",
			Backends:          []ProxyBackend{{ID: "b1", Host: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true}},
		},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded.Proxy.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(loaded.Proxy.Rules))
	}
	got := loaded.Proxy.Rules[0]
	if len(got.PathPrefixes) != 1 || got.PathPrefixes[0] != "/mcp" || !got.PathExact || got.UnmatchedBehavior != "404" {
		t.Fatalf("unexpected reloaded rule: %+v", got)
	}
}
