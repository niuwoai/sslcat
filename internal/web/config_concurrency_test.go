package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/xurenlu/sslcat/internal/config"
	"github.com/xurenlu/sslcat/internal/security"
)

// 本文件只放静态站点的回归用例：
//  1) 静态站点在被 API 并发编辑的同时对外提供静态请求/列表读取；
//  2) 配置热重载后，静态响应头必须来自新配置（不能残留旧快照/旧配置）；
//  3) 保存配置失败时不得返回成功，也不得改写已落盘的配置。
//
// 用例都走真实 handler / 真实静态响应路径（serveStatic），不直接改内部字段来伪造实现。

const staticSyncAdminPrefix = "/sslcat-panel"

// newStaticSyncConfig 生成一份能通过 Save 结构化校验的最小配置。
func newStaticSyncConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg := &config.Config{
		AdminPrefix: staticSyncAdminPrefix,
		ConfigFile:  filepath.Join(t.TempDir(), "sslcat.conf"),
	}
	cfg.Server.Port = 8443
	cfg.SSL.Email = "admin@static-sync.test"
	cfg.SSL.DisableSelfSigned = false
	return cfg
}

// newStaticSyncTestServer 组装一个只包含静态站点用例所需依赖的 Server。
// 鉴权使用 write 角色的 API token（与真实 Bearer 认证路径一致）。
func newStaticSyncTestServer(t *testing.T, cfg *config.Config, sites ...config.StaticSite) (*Server, string) {
	t.Helper()

	lg := logrus.New()
	lg.SetLevel(logrus.PanicLevel)
	entry := logrus.NewEntry(lg)

	tokenStore := security.NewTokenStore(filepath.Join(t.TempDir(), "tokens.json"))
	tok, err := tokenStore.Generate(security.TokenRoleWrite, "static-sync-test")
	if err != nil {
		t.Fatalf("生成测试 token 失败: %v", err)
	}

	sessionManager, err := NewSessionManagerFactory().CreateSessionManager(entry, "file", t.TempDir())
	if err != nil {
		t.Fatalf("创建会话管理器失败: %v", err)
	}

	cfg.StaticSites = append([]config.StaticSite(nil), sites...)

	return &Server{
		config:         cfg,
		log:            entry,
		tokenStore:     tokenStore,
		sessionManager: sessionManager,
		staticHandler:  NewStaticFileHandler(cfg),
	}, tok.Token
}

// writeStaticSyncTree 创建 <root>/index.html 与 <root>/assets/app.js，返回 root。
func writeStaticSyncTree(t *testing.T, jsBody string) string {
	t.Helper()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0755); err != nil {
		t.Fatalf("创建静态目录失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<html>index</html>"), 0644); err != nil {
		t.Fatalf("写入 index.html 失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "app.js"), []byte(jsBody), 0644); err != nil {
		t.Fatalf("写入 assets/app.js 失败: %v", err)
	}
	return root
}

// staticSyncPostSite 通过真实 API handler 创建/更新一个静态站点。
// 刻意不接收 *testing.T：它会在 goroutine 中被调用。
func staticSyncPostSite(s *Server, token, domain, root string, headers map[string]string) *httptest.ResponseRecorder {
	payload := map[string]interface{}{
		"domain":  domain,
		"root":    root,
		"index":   "index.html",
		"enabled": true,
		"headers": headers,
	}
	body, _ := json.Marshal(payload)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, staticSyncAdminPrefix+"/api/static-sites", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	s.handleAPIStaticSites(w, r)
	return w
}

// staticSyncGetSites 通过真实 API handler 读取站点列表。
func staticSyncGetSites(s *Server, token string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, staticSyncAdminPrefix+"/api/static-sites", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	s.handleAPIStaticSites(w, r)
	return w
}

// staticSyncServe 走真实静态响应路径（serveStatic）。
func staticSyncServe(s *Server, host, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = host
	s.serveStatic(w, r)
	return w
}

// 静态站点在被并发编辑期间，静态请求与列表读取不得看到被撕裂的数据。
// 该用例在 `go test -race` 下对 s.config.StaticSites 的并发读写会直接报竞争。
func TestConfigConcurrentStaticSiteEditAndStaticRead(t *testing.T) {
	stableDomain := "stable.static-sync.test"
	mutableDomain := "mutable.static-sync.test"

	const (
		stableBody  = "console.log('stable');"
		mutableBody = "console.log('mutable');"
	)

	stableRoot := writeStaticSyncTree(t, stableBody)
	mutableRoot := writeStaticSyncTree(t, mutableBody)

	s, token := newStaticSyncTestServer(t, newStaticSyncConfig(t))

	// 用 API 建立初始站点：既走真实写入路径，也让快照型实现完成初始化。
	initial := []struct {
		domain string
		root   string
		header string
	}{
		{stableDomain, stableRoot, "stable"},
		{mutableDomain, mutableRoot, "0000"},
	}
	for _, site := range initial {
		w := staticSyncPostSite(s, token, site.domain, site.root, map[string]string{"X-Iter": site.header})
		if w.Code != http.StatusOK {
			t.Fatalf("初始化站点 %s 失败: status=%d body=%s", site.domain, w.Code, w.Body.String())
		}
	}

	const (
		writeIterations = 20
		readerCount     = 6
		readIterations  = 12
	)

	var (
		wg       sync.WaitGroup
		failMu   sync.Mutex
		failures []string
	)
	record := func(format string, args ...interface{}) {
		failMu.Lock()
		if len(failures) < 20 {
			failures = append(failures, fmt.Sprintf(format, args...))
		}
		failMu.Unlock()
	}

	// 写入方：反复更新同一个站点（upsert，不新增条目），字段长度保持稳定。
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < writeIterations; i++ {
			headers := map[string]string{"X-Iter": fmt.Sprintf("%04d", i)}
			w := staticSyncPostSite(s, token, mutableDomain, mutableRoot, headers)
			if w.Code != http.StatusOK {
				record("并发写入返回 %d: %s", w.Code, w.Body.String())
			}
		}
	}()

	// 读取方：静态请求 + 列表接口。
	for r := 0; r < readerCount; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < readIterations; i++ {
				// 未被编辑的站点：任何时候都必须正常响应且内容正确。
				if w := staticSyncServe(s, stableDomain, "/assets/app.js"); w.Code != http.StatusOK {
					record("稳定站点响应异常: status=%d", w.Code)
				} else if body := w.Body.String(); body != stableBody {
					record("稳定站点内容异常: %q", body)
				}

				// 正被编辑的站点：只要求不出现服务端错误，内容正确或不命中均可
				// （并发切换 root/headers 期间的瞬时 404 不属于回归）。
				if w := staticSyncServe(s, mutableDomain, "/assets/app.js"); w.Code >= http.StatusInternalServerError {
					record("被编辑站点出现服务端错误: status=%d", w.Code)
				} else if w.Code == http.StatusOK && w.Body.String() != mutableBody {
					record("被编辑站点内容异常: %q", w.Body.String())
				}

				// 列表接口：必须始终是可解析的 JSON，且不丢失站点、不出现空 root。
				w := staticSyncGetSites(s, token)
				if w.Code != http.StatusOK {
					record("站点列表返回 %d: %s", w.Code, w.Body.String())
					continue
				}
				var payload struct {
					Success bool `json:"success"`
					Sites   []struct {
						Domain string `json:"domain"`
						Root   string `json:"root"`
					} `json:"sites"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
					record("站点列表不是合法 JSON: %v (body=%q)", err, w.Body.String())
					continue
				}
				sawStable := false
				for _, site := range payload.Sites {
					if site.Domain == stableDomain {
						sawStable = true
					}
					if (site.Domain == stableDomain || site.Domain == mutableDomain) && site.Root == "" {
						record("站点 %s 在并发编辑中读到了空 root", site.Domain)
					}
				}
				if !sawStable {
					record("站点列表丢失了未被编辑的站点: %s", w.Body.String())
				}
			}
		}()
	}

	wg.Wait()

	for _, failure := range failures {
		t.Errorf("%s", failure)
	}
}

// 热重载后静态响应头必须来自新配置：新头生效、被删除的头不得残留。
func TestConfigConcurrentStaticHeadersAfterReload(t *testing.T) {
	domain := "headers.static-sync.test"
	jsBody := "console.log('headers');"
	root := writeStaticSyncTree(t, jsBody)

	initialCfg := newStaticSyncConfig(t)
	s, token := newStaticSyncTestServer(t, initialCfg)

	// 通过 API 建立站点，携带 v1 响应头。
	w := staticSyncPostSite(s, token, domain, root, map[string]string{
		"X-Release": "v1",
		"X-Only-V1": "yes",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("创建站点失败: status=%d body=%s", w.Code, w.Body.String())
	}

	before := staticSyncServe(s, domain, "/assets/app.js")
	if before.Code != http.StatusOK {
		t.Fatalf("重载前静态请求失败: status=%d", before.Code)
	}
	if body := before.Body.String(); body != jsBody {
		t.Fatalf("重载前静态内容异常: %q", body)
	}
	if got := before.Header().Get("X-Release"); got != "v1" {
		t.Fatalf("重载前 X-Release 应为 v1，实际 %q", got)
	}
	if got := before.Header().Get("X-Only-V1"); got != "yes" {
		t.Fatalf("重载前 X-Only-V1 应为 yes，实际 %q", got)
	}

	// 重载：新配置对象（与真实重载一致，来源是重新加载出的 *config.Config）。
	reloaded := newStaticSyncConfig(t)
	reloaded.StaticSites = []config.StaticSite{{
		Domain:          domain,
		Root:            root,
		Index:           "index.html",
		Enabled:         true,
		ResponseHeaders: map[string]string{"X-Release": "v2"},
	}}
	s.UpdateConfig(reloaded)

	after := staticSyncServe(s, domain, "/assets/app.js")
	if after.Code != http.StatusOK {
		t.Fatalf("重载后静态请求失败: status=%d", after.Code)
	}
	if body := after.Body.String(); body != jsBody {
		t.Fatalf("重载后静态内容异常: %q", body)
	}
	if got := after.Header().Get("X-Release"); got != "v2" {
		t.Errorf("重载后 X-Release 应为 v2，实际 %q（静态响应头未跟随热重载）", got)
	}
	if got := after.Header().Get("X-Only-V1"); got != "" {
		t.Errorf("重载后不应再发送已被删除的 X-Only-V1，实际 %q（残留旧配置）", got)
	}
}

// 保存配置失败时：接口不得返回成功，且已落盘配置文件必须保持原样（不发布半成品）。
func TestConfigConcurrentStaticSiteSaveFailureNotPublished(t *testing.T) {
	cfg := newStaticSyncConfig(t)
	cfgPath := cfg.ConfigFile

	keepRoot := writeStaticSyncTree(t, "console.log('keep');")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0755); err != nil {
		t.Fatalf("创建配置目录失败: %v", err)
	}

	s, token := newStaticSyncTestServer(t, cfg, config.StaticSite{
		Domain:  "keep.static-sync.test",
		Root:    keepRoot,
		Index:   "index.html",
		Enabled: true,
	})

	// 先落盘一份基线配置。
	if err := s.config.Save(cfgPath); err != nil {
		t.Fatalf("基线配置保存失败: %v", err)
	}
	baseline, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("读取基线配置失败: %v", err)
	}
	if !bytes.Contains(baseline, []byte("keep.static-sync.test")) {
		t.Fatalf("基线配置缺少既有站点: %s", baseline)
	}

	// 让后续 Save 确定性失败（端口越界触发 Validate 拒绝），无需依赖文件权限。
	s.config.Server.Port = 0

	ghostDomain := "ghost.static-sync.test"
	ghostRoot := writeStaticSyncTree(t, "console.log('ghost');")
	w := staticSyncPostSite(s, token, ghostDomain, ghostRoot, map[string]string{"X-Ghost": "1"})

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("保存失败时应返回 500，实际 %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "failed to save config") {
		t.Errorf("保存失败的响应缺少错误说明: %s", body)
	}
	if strings.Contains(body, `"success":true`) || strings.Contains(body, `"success": true`) {
		t.Errorf("保存失败时不应返回 success=true: %s", body)
	}
	if strings.Contains(body, ghostDomain) {
		t.Errorf("保存失败时不应回显未生效的站点: %s", body)
	}
	for _, site := range s.staticSitesSnapshot() {
		if site.Domain == ghostDomain {
			t.Fatalf("保存失败的站点不应出现在请求快照中")
		}
	}
	if s.serveStatic(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://"+ghostDomain+"/app.js", nil)) {
		t.Fatal("保存失败的站点不应开始提供静态文件")
	}

	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("读取失败后的配置文件失败: %v", err)
	}
	if !bytes.Equal(baseline, after) {
		t.Errorf("保存失败后配置文件被改写（不得发布半成品）:\nbefore=%s\nafter=%s", baseline, after)
	}
	if bytes.Contains(after, []byte(ghostDomain)) {
		t.Errorf("保存失败的站点被写入了配置文件: %s", after)
	}
	if !bytes.Contains(after, []byte("keep.static-sync.test")) {
		t.Errorf("保存失败后既有站点从配置文件中丢失: %s", after)
	}
}
