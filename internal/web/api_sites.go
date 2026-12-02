package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/xurenlu/sslcat/internal/config"
)

// 静态站点配置的同步机制
//
// 静态站点配置同时被三条路径访问：
//  1. 管理 API（本文件与 web.go 中的表单处理器）读改写 s.config.StaticSites；
//  2. 请求路径（web.go 的 serveStatic、static_handler.go 的自定义响应头）读取；
//  3. 配置热重载（server_setup.go 的 UpdateConfig）整体替换 s.config。
//
// 为保证并发安全与“保存失败不生效”的语义，统一约定：
//   - 所有写入口经 updateStaticSites 串行执行（staticSitesMu），基于当前配置构造
//     候选列表，先对一个深拷贝的候选配置 Save，持久化成功后才发布；
//   - 请求路径只读取不可变快照（staticSitesSnapshot），不再直接遍历 s.config，
//     因此不会再持有旧配置指针指向的数据；
//   - 热重载在同一把锁内替换配置并重建快照。
var (
	// errStaticSiteNotFound 站点不存在（用于在写事务中回滚并映射为 404）。
	errStaticSiteNotFound = errors.New("static site not found")
	// errStaticSiteConflict 新域名已被占用（映射为 409）。
	errStaticSiteConflict = errors.New("static site domain conflict")
)

// cloneStaticSites 深拷贝静态站点列表，避免发布出去的快照与配置共享底层数组、
// 切片或映射。Config 内的 StaticSite 含切片与映射字段，浅拷贝仍会共享数据。
func cloneStaticSites(sites []config.StaticSite) []config.StaticSite {
	if len(sites) == 0 {
		return nil
	}
	out := make([]config.StaticSite, len(sites))
	for i := range sites {
		out[i] = cloneStaticSite(sites[i])
	}
	return out
}

// cloneStaticSite 深拷贝单个静态站点配置。
func cloneStaticSite(site config.StaticSite) config.StaticSite {
	clone := site

	if site.PathPrefixes != nil {
		clone.PathPrefixes = append([]string(nil), site.PathPrefixes...)
	}
	if site.ResponseHeaders != nil {
		clone.ResponseHeaders = make(map[string]string, len(site.ResponseHeaders))
		for k, v := range site.ResponseHeaders {
			clone.ResponseHeaders[k] = v
		}
	}
	if site.PathPrefixRules != nil {
		clone.PathPrefixRules = make([]config.PathPrefixRule, len(site.PathPrefixRules))
		for i := range site.PathPrefixRules {
			clone.PathPrefixRules[i] = clonePathPrefixRule(site.PathPrefixRules[i])
		}
	}
	return clone
}

// clonePathPrefixRule 深拷贝路径前缀规则（含后端列表）。
func clonePathPrefixRule(rule config.PathPrefixRule) config.PathPrefixRule {
	clone := rule
	if rule.Prefixes != nil {
		clone.Prefixes = append([]string(nil), rule.Prefixes...)
	}
	if rule.Backends != nil {
		clone.Backends = make([]config.ProxyBackend, len(rule.Backends))
		copy(clone.Backends, rule.Backends)
		for i := range clone.Backends {
			if rule.Backends[i].Metadata != nil {
				clone.Backends[i].Metadata = make(map[string]string, len(rule.Backends[i].Metadata))
				for k, v := range rule.Backends[i].Metadata {
					clone.Backends[i].Metadata[k] = v
				}
			}
		}
	}
	return clone
}

// cloneConfigForMutate 深拷贝整份配置，用于“先落盘、后发布”的写事务。
//
// Config 内部含大量切片/映射/指针字段，`clone := *c` 仍与运行配置共享底层数据；
// 而 Config.Save 会修改 receiver（Proxy.Rules 的兼容字段升级、保存路径回退时改写
// ConfigFile），所以保存候选配置时必须使用深拷贝，否则保存失败时运行配置已被污染。
// 这里通过 JSON 往返复制（Config 的字段均可导出），再恢复 json:"-" 的运行期字段。
func cloneConfigForMutate(c *config.Config) (*config.Config, error) {
	if c == nil {
		return nil, errors.New("server config is nil")
	}

	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}

	clone := &config.Config{}
	if err := json.Unmarshal(data, clone); err != nil {
		return nil, err
	}

	clone.Security.BlockDuration = c.Security.BlockDuration
	clone.ConfigFile = c.ConfigFile
	return clone, nil
}

// staticSitesSnapshot 返回当前静态站点配置的不可变快照。
//
// 调用方不得修改返回值；快照在重建时整体替换，因此请求路径可以无锁读取。
// 未初始化快照时（例如测试直接构造 Server）在发布锁内复制初始配置。
func (s *Server) staticSitesSnapshot() []config.StaticSite {
	if p := s.staticSites.Load(); p != nil {
		return *p
	}
	s.staticSitesMu.Lock()
	defer s.staticSitesMu.Unlock()
	if p := s.staticSites.Load(); p != nil {
		return *p
	}
	if s.config == nil {
		return nil
	}
	return cloneStaticSites(s.config.StaticSites)
}

// publishStaticSitesLocked 用给定列表重建请求快照。调用方必须持有 staticSitesMu。
func (s *Server) publishStaticSitesLocked(sites []config.StaticSite) {
	snapshot := cloneStaticSites(sites)
	s.staticSites.Store(&snapshot)
}

// publishStaticSites 重建请求快照（自行加锁）。
func (s *Server) publishStaticSites(sites []config.StaticSite) {
	s.staticSitesMu.Lock()
	defer s.staticSitesMu.Unlock()
	s.publishStaticSitesLocked(sites)
}

// updateStaticSites 串行执行一次静态站点写事务。
//
// mutate 接收当前静态站点的深拷贝，返回变更后的完整列表（也可以返回错误以放弃修改）。
// 只有在候选配置持久化成功后，才会把结果发布到运行配置与请求快照；因此保存失败不会
// 影响正在处理请求的配置。多个管理请求会依次执行，后一个请求基于前一个请求已发布的
// 结果构造候选列表，不会互相覆盖（避免“最后一个写入者赢”的丢失更新）。
func (s *Server) updateStaticSites(mutate func(current []config.StaticSite) ([]config.StaticSite, error)) ([]config.StaticSite, error) {
	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	current := cloneStaticSites(s.config.StaticSites)
	next, err := mutate(current)
	if err != nil {
		return nil, err
	}

	// 发布出去的数据必须是私有副本，避免与调用方持有的切片共享底层数组。
	next = cloneStaticSites(next)

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		return nil, err
	}
	candidate.StaticSites = cloneStaticSites(next)
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		// 保存失败：不修改运行配置，也不重建快照。
		return nil, err
	}

	// 持久化成功后整体发布候选配置，静态站点与其他配置字段保持同一版本。
	s.updateConfigLocked(candidate)
	return next, nil
}

// handleAPIStaticSites 获取静态站点列表
func (s *Server) handleAPIStaticSites(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, true) {
		return
	}

	if r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"sites":   s.staticSitesSnapshot(),
		})
		return
	}

	if r.Method == "POST" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain           string                  `json:"domain"`
			Root             string                  `json:"root"`
			Index            string                  `json:"index"`
			Enabled          bool                    `json:"enabled"`
			Headers          map[string]string       `json:"headers"`
			PathPrefixRules  []config.PathPrefixRule `json:"path_prefix_rules"`
			AccessLogEnabled *bool                   `json:"access_log_enabled,omitempty"`
			AccessLogPath    string                  `json:"access_log_path,omitempty"`
			HTTP2Enabled     *bool                   `json:"http2_enabled,omitempty"`
			HTTP3Enabled     *bool                   `json:"http3_enabled,omitempty"`
			TryFiles         bool                    `json:"try_files"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON"})
			return
		}

		if req.Domain == "" || req.Root == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "domain and root are required"})
			return
		}

		if req.Index == "" {
			req.Index = "index.html"
		}

		newSite := config.StaticSite{
			Domain:           req.Domain,
			Root:             req.Root,
			Index:            req.Index,
			Enabled:          req.Enabled,
			ResponseHeaders:  sanitizeHeaderMap(req.Headers),
			PathPrefixRules:  req.PathPrefixRules,
			AccessLogEnabled: req.AccessLogEnabled,
			AccessLogPath:    req.AccessLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
			TryFiles:         req.TryFiles,
		}

		// 统一写事务：候选配置先落盘，成功后才发布到运行时配置与请求快照。
		// 存在同域名站点时覆盖，否则追加，避免并发管理请求互相覆盖。
		existingIndex := -1
		if _, err := s.updateStaticSites(func(current []config.StaticSite) ([]config.StaticSite, error) {
			for i := range current {
				if current[i].Domain == newSite.Domain {
					current[i] = cloneStaticSite(newSite)
					existingIndex = i
					return current, nil
				}
			}
			return append(current, cloneStaticSite(newSite)), nil
		}); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
			return
		}

		// 异步尝试为该域名预取/申请证书（若启用 ACME），避免阻塞 API 响应
		if s.sslManager != nil {
			go func(domain string) {
				if err := s.sslManager.EnsureDomainCert(domain); err != nil {
					s.log.Warnf("Failed to prefetch certificate for static site %s: %v", domain, err)
				}
			}(req.Domain)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"site":    newSite,
			"action":  map[bool]string{true: "updated", false: "created"}[existingIndex >= 0],
		})
		return
	}

	if r.Method == "PUT" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain           string                  `json:"domain"`
			Root             string                  `json:"root"`
			Index            string                  `json:"index"`
			Enabled          bool                    `json:"enabled"`
			Headers          map[string]string       `json:"headers"`
			PathPrefixRules  []config.PathPrefixRule `json:"path_prefix_rules"`
			AccessLogEnabled *bool                   `json:"access_log_enabled,omitempty"`
			AccessLogPath    string                  `json:"access_log_path,omitempty"`
			HTTP2Enabled     *bool                   `json:"http2_enabled,omitempty"`
			HTTP3Enabled     *bool                   `json:"http3_enabled,omitempty"`
			TryFiles         bool                    `json:"try_files"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON"})
			return
		}

		if req.Domain == "" || req.Root == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "domain and root are required"})
			return
		}

		if req.Index == "" {
			req.Index = "index.html"
		}

		// 更新站点：统一写事务，先落盘，成功后才发布
		updatedSite := config.StaticSite{
			Domain:           req.Domain,
			Root:             req.Root,
			Index:            req.Index,
			Enabled:          req.Enabled,
			ResponseHeaders:  sanitizeHeaderMap(req.Headers),
			PathPrefixRules:  req.PathPrefixRules,
			AccessLogEnabled: req.AccessLogEnabled,
			AccessLogPath:    req.AccessLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
			TryFiles:         req.TryFiles,
		}

		published, err := s.updateStaticSites(func(current []config.StaticSite) ([]config.StaticSite, error) {
			for i := range current {
				if current[i].Domain == updatedSite.Domain {
					current[i] = cloneStaticSite(updatedSite)
					return current, nil
				}
			}
			return nil, errStaticSiteNotFound
		})
		if err != nil {
			if errors.Is(err, errStaticSiteNotFound) {
				w.WriteHeader(http.StatusNotFound)
				json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"site":    findStaticSiteByDomain(published, updatedSite.Domain),
			"action":  "updated",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// handleAPIPHPSites 获取PHP站点列表
func (s *Server) handleAPIPHPSites(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, true) {
		return
	}

	if r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"sites":   s.currentConfig().PHPSites,
		})
		return
	}

	if r.Method == "POST" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain           string                  `json:"domain"`
			Root             string                  `json:"root"`
			Index            string                  `json:"index"`
			Enabled          bool                    `json:"enabled"`
			FCGIAddr         string                  `json:"fcgi_addr"`
			Vars             map[string]string       `json:"vars"`
			PHPAdminIni      map[string]string       `json:"php_admin_ini"`
			Headers          map[string]string       `json:"headers"`
			PathPrefixRules  []config.PathPrefixRule `json:"path_prefix_rules"`
			AccessLogEnabled *bool                   `json:"access_log_enabled,omitempty"`
			AccessLogPath    string                  `json:"access_log_path,omitempty"`
			HTTP2Enabled     *bool                   `json:"http2_enabled,omitempty"`
			HTTP3Enabled     *bool                   `json:"http3_enabled,omitempty"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON"})
			return
		}

		if req.Domain == "" || req.Root == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "domain and root are required"})
			return
		}

		if _, err := buildPHPAdminValue(req.PHPAdminIni); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		if req.Index == "" {
			req.Index = "index.php"
		}
		if req.FCGIAddr == "" {
			req.FCGIAddr = "127.0.0.1:9000"
		}
		if req.Vars == nil {
			req.Vars = make(map[string]string)
		}

		existingIndex := -1
		newSite := config.PHPSite{
			Domain:           req.Domain,
			Root:             req.Root,
			Index:            req.Index,
			Enabled:          req.Enabled,
			FCGIAddr:         req.FCGIAddr,
			Vars:             req.Vars,
			PHPAdminIni:      sanitizePHPAdminIni(req.PHPAdminIni),
			ResponseHeaders:  sanitizeHeaderMap(req.Headers),
			PathPrefixRules:  req.PathPrefixRules,
			AccessLogEnabled: req.AccessLogEnabled,
			AccessLogPath:    req.AccessLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
		}

		if err := s.applyConfigEditLocked(func(candidate *config.Config) error {
			for i, site := range candidate.PHPSites {
				if site.Domain == req.Domain {
					existingIndex = i
					break
				}
			}
			if existingIndex >= 0 {
				candidate.PHPSites[existingIndex] = newSite
			} else {
				candidate.PHPSites = append(candidate.PHPSites, newSite)
			}
			return nil
		}); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
			return
		}

		// 异步尝试为该域名预取/申请证书（若启用 ACME），避免阻塞 API 响应
		if s.sslManager != nil {
			go func(domain string) {
				if err := s.sslManager.EnsureDomainCert(domain); err != nil {
					s.log.Warnf("Failed to prefetch certificate for PHP site %s: %v", domain, err)
				}
			}(req.Domain)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"site":    newSite,
			"action":  map[bool]string{true: "updated", false: "created"}[existingIndex >= 0],
		})
		return
	}

	if r.Method == "PUT" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain           string                  `json:"domain"`
			Root             string                  `json:"root"`
			Index            string                  `json:"index"`
			Enabled          bool                    `json:"enabled"`
			FCGIAddr         string                  `json:"fcgi_addr"`
			Vars             map[string]string       `json:"vars"`
			PHPAdminIni      map[string]string       `json:"php_admin_ini"`
			Headers          map[string]string       `json:"headers"`
			PathPrefixRules  []config.PathPrefixRule `json:"path_prefix_rules"`
			AccessLogEnabled *bool                   `json:"access_log_enabled,omitempty"`
			AccessLogPath    string                  `json:"access_log_path,omitempty"`
			HTTP2Enabled     *bool                   `json:"http2_enabled,omitempty"`
			HTTP3Enabled     *bool                   `json:"http3_enabled,omitempty"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON"})
			return
		}

		if req.Domain == "" || req.Root == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "domain and root are required"})
			return
		}

		if req.Index == "" {
			req.Index = "index.php"
		}
		if req.FCGIAddr == "" {
			req.FCGIAddr = "127.0.0.1:9000"
		}
		if req.Vars == nil {
			req.Vars = make(map[string]string)
		}

		if _, err := buildPHPAdminValue(req.PHPAdminIni); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		updatedSite := config.PHPSite{
			Domain:           req.Domain,
			Root:             req.Root,
			Index:            req.Index,
			Enabled:          req.Enabled,
			FCGIAddr:         req.FCGIAddr,
			Vars:             req.Vars,
			PHPAdminIni:      sanitizePHPAdminIni(req.PHPAdminIni),
			ResponseHeaders:  sanitizeHeaderMap(req.Headers),
			PathPrefixRules:  req.PathPrefixRules,
			AccessLogEnabled: req.AccessLogEnabled,
			AccessLogPath:    req.AccessLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
		}

		errPHPSiteNotFound := errors.New("site not found")
		err := s.applyConfigEditLocked(func(candidate *config.Config) error {
			for i, site := range candidate.PHPSites {
				if site.Domain == req.Domain {
					candidate.PHPSites[i] = updatedSite
					return nil
				}
			}
			return errPHPSiteNotFound
		})
		if errors.Is(err, errPHPSiteNotFound) {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"site":    updatedSite,
			"action":  "updated",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// findStaticSiteByDomain 在给定列表中查找指定域名的静态站点（列表来自写事务的发布结果）。
// 未找到时返回零值站点；调用点都处于写事务成功之后，域名必然存在。
func findStaticSiteByDomain(sites []config.StaticSite, domain string) config.StaticSite {
	for _, site := range sites {
		if site.Domain == domain {
			return site
		}
	}
	return config.StaticSite{}
}

// handleAPIStaticSitesDelete 删除静态站点
func (s *Server) handleAPIStaticSitesDelete(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) { // 需要写权限
		return
	}

	if r.Method != "DELETE" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "domain parameter is required"})
		return
	}

	// 删除站点：统一写事务，先落盘，成功后才发布到运行时与请求快照
	var deletedSite config.StaticSite
	if _, err := s.updateStaticSites(func(current []config.StaticSite) ([]config.StaticSite, error) {
		targetIndex := -1
		for i := range current {
			if current[i].Domain == domain {
				targetIndex = i
				break
			}
		}
		if targetIndex < 0 {
			return nil, errStaticSiteNotFound
		}
		deletedSite = current[targetIndex]
		next := make([]config.StaticSite, 0, len(current)-1)
		next = append(next, current[:targetIndex]...)
		next = append(next, current[targetIndex+1:]...)
		return next, nil
	}); err != nil {
		if errors.Is(err, errStaticSiteNotFound) {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":      true,
		"deleted_site": deletedSite,
	})
}

// handleAPIPHPSitesDelete 删除PHP站点
func (s *Server) handleAPIPHPSitesDelete(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) { // 需要写权限
		return
	}

	if r.Method != "DELETE" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "domain parameter is required"})
		return
	}

	var deletedSite config.PHPSite
	errPHPSiteNotFound := errors.New("site not found")
	err := s.applyConfigEditLocked(func(candidate *config.Config) error {
		for i, site := range candidate.PHPSites {
			if site.Domain == domain {
				deletedSite = site
				candidate.PHPSites = append(candidate.PHPSites[:i], candidate.PHPSites[i+1:]...)
				return nil
			}
		}
		return errPHPSiteNotFound
	})
	if errors.Is(err, errPHPSiteNotFound) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":      true,
		"deleted_site": deletedSite,
	})
}

// handleAPIStaticSitesRename 重命名静态站点域名
func (s *Server) handleAPIStaticSitesRename(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) {
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		OldDomain string `json:"old_domain"`
		NewDomain string `json:"new_domain"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON"})
		return
	}

	if req.OldDomain == "" || req.NewDomain == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "old_domain and new_domain are required"})
		return
	}

	if req.OldDomain == req.NewDomain {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "old_domain and new_domain cannot be the same"})
		return
	}

	// 重命名域名：统一写事务，先落盘，成功后才发布到运行时与请求快照
	published, err := s.updateStaticSites(func(current []config.StaticSite) ([]config.StaticSite, error) {
		for _, site := range current {
			if site.Domain == req.NewDomain {
				return nil, errStaticSiteConflict
			}
		}
		for i := range current {
			if current[i].Domain == req.OldDomain {
				current[i].Domain = req.NewDomain
				return current, nil
			}
		}
		return nil, errStaticSiteNotFound
	})
	if err != nil {
		switch {
		case errors.Is(err, errStaticSiteConflict):
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{"error": "new domain already exists"})
		case errors.Is(err, errStaticSiteNotFound):
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
		default:
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
		}
		return
	}

	s.log.Infof("Renamed static site from %s to %s", req.OldDomain, req.NewDomain)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"site":    findStaticSiteByDomain(published, req.NewDomain),
	})
}

// handleAPIPHPSitesRename 重命名PHP站点域名
func (s *Server) handleAPIPHPSitesRename(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) {
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		OldDomain string `json:"old_domain"`
		NewDomain string `json:"new_domain"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid JSON"})
		return
	}

	if req.OldDomain == "" || req.NewDomain == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "old_domain and new_domain are required"})
		return
	}

	if req.OldDomain == req.NewDomain {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "old_domain and new_domain cannot be the same"})
		return
	}

	var renamed config.PHPSite
	err := s.applyConfigEditLocked(func(candidate *config.Config) error {
		for _, site := range candidate.PHPSites {
			if site.Domain == req.NewDomain {
				return errStaticSiteConflict
			}
		}
		for i := range candidate.PHPSites {
			if candidate.PHPSites[i].Domain == req.OldDomain {
				candidate.PHPSites[i].Domain = req.NewDomain
				renamed = candidate.PHPSites[i]
				return nil
			}
		}
		return errStaticSiteNotFound
	})
	if err != nil {
		status, message := http.StatusInternalServerError, "failed to save config"
		switch {
		case errors.Is(err, errStaticSiteConflict):
			status, message = http.StatusConflict, "new domain already exists"
		case errors.Is(err, errStaticSiteNotFound):
			status, message = http.StatusNotFound, "site not found"
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": message})
		return
	}

	s.log.Infof("Renamed PHP site from %s to %s", req.OldDomain, req.NewDomain)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "site": renamed})
}
