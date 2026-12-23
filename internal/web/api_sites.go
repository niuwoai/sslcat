package web

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/xurenlu/sslcat/internal/config"
)

// handleAPIStaticSites 获取静态站点列表
func (s *Server) handleAPIStaticSites(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.authorizeAPI(w, r, true) {
		return
	}

	if r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"sites":   newStaticSiteAPIResponses(cfg.StaticSites),
		})
		return
	}

	if r.Method == "POST" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain              string                      `json:"domain"`
			Root                string                      `json:"root"`
			Index               string                      `json:"index"`
			Enabled             bool                        `json:"enabled"`
			Headers             map[string]string           `json:"headers"`
			PathPrefixRules     []config.PathPrefixRule     `json:"path_prefix_rules"`
			AccessLogEnabled    *bool                       `json:"access_log_enabled,omitempty"`
			AccessLogPath       string                      `json:"access_log_path,omitempty"`
			ErrorLogEnabled     *bool                       `json:"error_log_enabled,omitempty"`
			ErrorLogPath        string                      `json:"error_log_path,omitempty"`
			HTTP2Enabled        *bool                       `json:"http2_enabled,omitempty"`
			HTTP3Enabled        *bool                       `json:"http3_enabled,omitempty"`
			TryFiles            bool                        `json:"try_files"`
			BasicAuth           *staticSiteBasicAuthRequest `json:"basic_auth,omitempty"`
			AuthEnabled         bool                        `json:"auth_enabled"`
			AuthUsers           []config.ProxyAuthUser      `json:"auth_users,omitempty"`
			AuthSessionTimeout  int                         `json:"auth_session_timeout,omitempty"`
			AuthCookieDomain    string                      `json:"auth_cookie_domain,omitempty"`
			AuthRequireUsername *bool                       `json:"auth_require_username,omitempty"`
			AuthPasswordEnabled *bool                       `json:"auth_password_enabled,omitempty"`
			AuthWebAuthnEnabled bool                        `json:"auth_webauthn_enabled,omitempty"`
			AuthSessionSliding  *bool                       `json:"auth_session_sliding,omitempty"`
			AuthScope           string                      `json:"auth_scope,omitempty"`
			AuthPublicPaths     []string                    `json:"auth_public_paths,omitempty"`
			AuthProtectedPaths  []string                    `json:"auth_protected_paths,omitempty"`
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

		// 检查是否已存在
		existingIndex := -1
		for i, site := range cfg.StaticSites {
			if site.Domain == req.Domain {
				existingIndex = i
				break
			}
		}
		var existingBasicAuth *config.StaticSiteBasicAuth
		wasAuthEnabled := false
		if existingIndex >= 0 {
			existingBasicAuth = cfg.StaticSites[existingIndex].BasicAuth
			wasAuthEnabled = cfg.StaticSites[existingIndex].AuthEnabled
		}
		basicAuth, err := buildStaticSiteBasicAuth(req.BasicAuth, existingBasicAuth)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		siteAuth := &config.SiteAuthConfig{
			Domain:              req.Domain,
			AuthEnabled:         req.AuthEnabled,
			AuthUsers:           req.AuthUsers,
			AuthSessionTimeout:  req.AuthSessionTimeout,
			AuthCookieDomain:    req.AuthCookieDomain,
			AuthRequireUsername: req.AuthRequireUsername,
			AuthPasswordEnabled: req.AuthPasswordEnabled,
			AuthWebAuthnEnabled: req.AuthWebAuthnEnabled,
			AuthSessionSliding:  req.AuthSessionSliding,
			AuthScope:           req.AuthScope,
			AuthPublicPaths:     req.AuthPublicPaths,
			AuthProtectedPaths:  req.AuthProtectedPaths,
		}
		if err := siteAuth.NormalizeAndValidate(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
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
			ErrorLogEnabled:  req.ErrorLogEnabled,
			ErrorLogPath:     req.ErrorLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
			TryFiles:         req.TryFiles,
			BasicAuth:        basicAuth,
		}
		newSite.ApplyAccessControl(siteAuth)

		if existingIndex >= 0 {
			cfg.StaticSites[existingIndex] = newSite
		} else {
			cfg.StaticSites = append(cfg.StaticSites, newSite)
		}
		if wasAuthEnabled && !siteAuth.AuthEnabled && s.proxyAuthManager != nil {
			s.proxyAuthManager.ClearDomainSessions(req.Domain)
		}

		if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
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
			"site":    newStaticSiteAPIResponse(newSite),
			"action":  map[bool]string{true: "updated", false: "created"}[existingIndex >= 0],
		})
		return
	}

	if r.Method == "PUT" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain              string                      `json:"domain"`
			Root                string                      `json:"root"`
			Index               string                      `json:"index"`
			Enabled             bool                        `json:"enabled"`
			Headers             map[string]string           `json:"headers"`
			PathPrefixRules     []config.PathPrefixRule     `json:"path_prefix_rules"`
			AccessLogEnabled    *bool                       `json:"access_log_enabled,omitempty"`
			AccessLogPath       string                      `json:"access_log_path,omitempty"`
			ErrorLogEnabled     *bool                       `json:"error_log_enabled,omitempty"`
			ErrorLogPath        string                      `json:"error_log_path,omitempty"`
			HTTP2Enabled        *bool                       `json:"http2_enabled,omitempty"`
			HTTP3Enabled        *bool                       `json:"http3_enabled,omitempty"`
			TryFiles            bool                        `json:"try_files"`
			BasicAuth           *staticSiteBasicAuthRequest `json:"basic_auth,omitempty"`
			AuthEnabled         bool                        `json:"auth_enabled"`
			AuthUsers           []config.ProxyAuthUser      `json:"auth_users,omitempty"`
			AuthSessionTimeout  int                         `json:"auth_session_timeout,omitempty"`
			AuthCookieDomain    string                      `json:"auth_cookie_domain,omitempty"`
			AuthRequireUsername *bool                       `json:"auth_require_username,omitempty"`
			AuthPasswordEnabled *bool                       `json:"auth_password_enabled,omitempty"`
			AuthWebAuthnEnabled bool                        `json:"auth_webauthn_enabled,omitempty"`
			AuthSessionSliding  *bool                       `json:"auth_session_sliding,omitempty"`
			AuthScope           string                      `json:"auth_scope,omitempty"`
			AuthPublicPaths     []string                    `json:"auth_public_paths,omitempty"`
			AuthProtectedPaths  []string                    `json:"auth_protected_paths,omitempty"`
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

		// 查找现有站点
		existingIndex := -1
		for i, site := range cfg.StaticSites {
			if site.Domain == req.Domain {
				existingIndex = i
				break
			}
		}

		if existingIndex < 0 {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
			return
		}
		wasAuthEnabled := cfg.StaticSites[existingIndex].AuthEnabled
		basicAuth, err := buildStaticSiteBasicAuth(req.BasicAuth, cfg.StaticSites[existingIndex].BasicAuth)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		siteAuth := &config.SiteAuthConfig{
			Domain:              req.Domain,
			AuthEnabled:         req.AuthEnabled,
			AuthUsers:           req.AuthUsers,
			AuthSessionTimeout:  req.AuthSessionTimeout,
			AuthCookieDomain:    req.AuthCookieDomain,
			AuthRequireUsername: req.AuthRequireUsername,
			AuthPasswordEnabled: req.AuthPasswordEnabled,
			AuthWebAuthnEnabled: req.AuthWebAuthnEnabled,
			AuthSessionSliding:  req.AuthSessionSliding,
			AuthScope:           req.AuthScope,
			AuthPublicPaths:     req.AuthPublicPaths,
			AuthProtectedPaths:  req.AuthProtectedPaths,
		}
		if err := siteAuth.NormalizeAndValidate(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		// 更新站点
		updatedSite := config.StaticSite{
			Domain:           req.Domain,
			Root:             req.Root,
			Index:            req.Index,
			Enabled:          req.Enabled,
			ResponseHeaders:  sanitizeHeaderMap(req.Headers),
			PathPrefixRules:  req.PathPrefixRules,
			AccessLogEnabled: req.AccessLogEnabled,
			AccessLogPath:    req.AccessLogPath,
			ErrorLogEnabled:  req.ErrorLogEnabled,
			ErrorLogPath:     req.ErrorLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
			TryFiles:         req.TryFiles,
			BasicAuth:        basicAuth,
		}
		updatedSite.ApplyAccessControl(siteAuth)
		cfg.StaticSites[existingIndex] = updatedSite

		if wasAuthEnabled && !siteAuth.AuthEnabled && s.proxyAuthManager != nil {
			s.proxyAuthManager.ClearDomainSessions(req.Domain)
		}

		if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"site":    newStaticSiteAPIResponse(s.config.StaticSites[existingIndex]),
			"action":  "updated",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// handleAPIPHPSites 获取PHP站点列表
func (s *Server) handleAPIPHPSites(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.authorizeAPI(w, r, true) {
		return
	}

	if r.Method == "GET" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"sites":   cfg.PHPSites,
		})
		return
	}

	if r.Method == "POST" {
		if !s.authorizeAPI(w, r, false) { // 需要写权限
			return
		}

		var req struct {
			Domain              string                  `json:"domain"`
			Root                string                  `json:"root"`
			Index               string                  `json:"index"`
			Enabled             bool                    `json:"enabled"`
			FCGIAddr            string                  `json:"fcgi_addr"`
			Vars                map[string]string       `json:"vars"`
			PHPAdminIni         map[string]string       `json:"php_admin_ini"`
			Headers             map[string]string       `json:"headers"`
			PathPrefixRules     []config.PathPrefixRule `json:"path_prefix_rules"`
			AccessLogEnabled    *bool                   `json:"access_log_enabled,omitempty"`
			AccessLogPath       string                  `json:"access_log_path,omitempty"`
			ErrorLogEnabled     *bool                   `json:"error_log_enabled,omitempty"`
			ErrorLogPath        string                  `json:"error_log_path,omitempty"`
			HTTP2Enabled        *bool                   `json:"http2_enabled,omitempty"`
			HTTP3Enabled        *bool                   `json:"http3_enabled,omitempty"`
			AuthEnabled         bool                    `json:"auth_enabled"`
			AuthUsers           []config.ProxyAuthUser  `json:"auth_users,omitempty"`
			AuthSessionTimeout  int                     `json:"auth_session_timeout,omitempty"`
			AuthCookieDomain    string                  `json:"auth_cookie_domain,omitempty"`
			AuthRequireUsername *bool                   `json:"auth_require_username,omitempty"`
			AuthPasswordEnabled *bool                   `json:"auth_password_enabled,omitempty"`
			AuthWebAuthnEnabled bool                    `json:"auth_webauthn_enabled,omitempty"`
			AuthSessionSliding  *bool                   `json:"auth_session_sliding,omitempty"`
			AuthScope           string                  `json:"auth_scope,omitempty"`
			AuthPublicPaths     []string                `json:"auth_public_paths,omitempty"`
			AuthProtectedPaths  []string                `json:"auth_protected_paths,omitempty"`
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

		siteAuth := &config.SiteAuthConfig{
			Domain:              req.Domain,
			AuthEnabled:         req.AuthEnabled,
			AuthUsers:           req.AuthUsers,
			AuthSessionTimeout:  req.AuthSessionTimeout,
			AuthCookieDomain:    req.AuthCookieDomain,
			AuthRequireUsername: req.AuthRequireUsername,
			AuthPasswordEnabled: req.AuthPasswordEnabled,
			AuthWebAuthnEnabled: req.AuthWebAuthnEnabled,
			AuthSessionSliding:  req.AuthSessionSliding,
			AuthScope:           req.AuthScope,
			AuthPublicPaths:     req.AuthPublicPaths,
			AuthProtectedPaths:  req.AuthProtectedPaths,
		}
		if err := siteAuth.NormalizeAndValidate(); err != nil {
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

		// 检查是否已存在
		existingIndex := -1
		for i, site := range cfg.PHPSites {
			if site.Domain == req.Domain {
				existingIndex = i
				break
			}
		}
		wasAuthEnabled := existingIndex >= 0 && cfg.PHPSites[existingIndex].AuthEnabled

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
			ErrorLogEnabled:  req.ErrorLogEnabled,
			ErrorLogPath:     req.ErrorLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
		}
		newSite.ApplyAccessControl(siteAuth)

		if existingIndex >= 0 {
			cfg.PHPSites[existingIndex] = newSite
		} else {
			cfg.PHPSites = append(cfg.PHPSites, newSite)
		}
		if wasAuthEnabled && !siteAuth.AuthEnabled && s.proxyAuthManager != nil {
			s.proxyAuthManager.ClearDomainSessions(req.Domain)
		}

		if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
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
			Domain              string                  `json:"domain"`
			Root                string                  `json:"root"`
			Index               string                  `json:"index"`
			Enabled             bool                    `json:"enabled"`
			FCGIAddr            string                  `json:"fcgi_addr"`
			Vars                map[string]string       `json:"vars"`
			PHPAdminIni         map[string]string       `json:"php_admin_ini"`
			Headers             map[string]string       `json:"headers"`
			PathPrefixRules     []config.PathPrefixRule `json:"path_prefix_rules"`
			AccessLogEnabled    *bool                   `json:"access_log_enabled,omitempty"`
			AccessLogPath       string                  `json:"access_log_path,omitempty"`
			ErrorLogEnabled     *bool                   `json:"error_log_enabled,omitempty"`
			ErrorLogPath        string                  `json:"error_log_path,omitempty"`
			HTTP2Enabled        *bool                   `json:"http2_enabled,omitempty"`
			HTTP3Enabled        *bool                   `json:"http3_enabled,omitempty"`
			AuthEnabled         bool                    `json:"auth_enabled"`
			AuthUsers           []config.ProxyAuthUser  `json:"auth_users,omitempty"`
			AuthSessionTimeout  int                     `json:"auth_session_timeout,omitempty"`
			AuthCookieDomain    string                  `json:"auth_cookie_domain,omitempty"`
			AuthRequireUsername *bool                   `json:"auth_require_username,omitempty"`
			AuthPasswordEnabled *bool                   `json:"auth_password_enabled,omitempty"`
			AuthWebAuthnEnabled bool                    `json:"auth_webauthn_enabled,omitempty"`
			AuthSessionSliding  *bool                   `json:"auth_session_sliding,omitempty"`
			AuthScope           string                  `json:"auth_scope,omitempty"`
			AuthPublicPaths     []string                `json:"auth_public_paths,omitempty"`
			AuthProtectedPaths  []string                `json:"auth_protected_paths,omitempty"`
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

		siteAuth := &config.SiteAuthConfig{
			Domain:              req.Domain,
			AuthEnabled:         req.AuthEnabled,
			AuthUsers:           req.AuthUsers,
			AuthSessionTimeout:  req.AuthSessionTimeout,
			AuthCookieDomain:    req.AuthCookieDomain,
			AuthRequireUsername: req.AuthRequireUsername,
			AuthPasswordEnabled: req.AuthPasswordEnabled,
			AuthWebAuthnEnabled: req.AuthWebAuthnEnabled,
			AuthSessionSliding:  req.AuthSessionSliding,
			AuthScope:           req.AuthScope,
			AuthPublicPaths:     req.AuthPublicPaths,
			AuthProtectedPaths:  req.AuthProtectedPaths,
		}
		if err := siteAuth.NormalizeAndValidate(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		// 查找现有站点
		existingIndex := -1
		for i, site := range cfg.PHPSites {
			if site.Domain == req.Domain {
				existingIndex = i
				break
			}
		}

		if existingIndex < 0 {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
			return
		}
		wasAuthEnabled := cfg.PHPSites[existingIndex].AuthEnabled

		// 更新站点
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
			ErrorLogEnabled:  req.ErrorLogEnabled,
			ErrorLogPath:     req.ErrorLogPath,
			HTTP2Enabled:     req.HTTP2Enabled,
			HTTP3Enabled:     req.HTTP3Enabled,
		}
		updatedSite.ApplyAccessControl(siteAuth)
		cfg.PHPSites[existingIndex] = updatedSite

		if wasAuthEnabled && !siteAuth.AuthEnabled && s.proxyAuthManager != nil {
			s.proxyAuthManager.ClearDomainSessions(req.Domain)
		}

		if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"site":    s.config.PHPSites[existingIndex],
			"action":  "updated",
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// handleAPIStaticSitesDelete 删除静态站点
func (s *Server) handleAPIStaticSitesDelete(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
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

	// 查找并删除
	targetIndex := -1
	for i, site := range cfg.StaticSites {
		if site.Domain == domain {
			targetIndex = i
			break
		}
	}

	if targetIndex < 0 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
		return
	}

	deletedSite := cfg.StaticSites[targetIndex]
	cfg.StaticSites = append(cfg.StaticSites[:targetIndex], cfg.StaticSites[targetIndex+1:]...)

	if deletedSite.AuthEnabled && s.proxyAuthManager != nil {
		s.proxyAuthManager.ClearDomainSessions(deletedSite.Domain)
	}

	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":      true,
		"deleted_site": newStaticSiteAPIResponse(deletedSite),
	})
}

// handleAPIPHPSitesDelete 删除PHP站点
func (s *Server) handleAPIPHPSitesDelete(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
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

	// 查找并删除
	targetIndex := -1
	for i, site := range cfg.PHPSites {
		if site.Domain == domain {
			targetIndex = i
			break
		}
	}

	if targetIndex < 0 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
		return
	}

	deletedSite := cfg.PHPSites[targetIndex]
	cfg.PHPSites = append(cfg.PHPSites[:targetIndex], cfg.PHPSites[targetIndex+1:]...)

	if deletedSite.AuthEnabled && s.proxyAuthManager != nil {
		s.proxyAuthManager.ClearDomainSessions(deletedSite.Domain)
	}

	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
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
	cfg := s.configSnapshot()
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

	// 检查新域名是否已存在
	for _, site := range cfg.StaticSites {
		if site.Domain == req.NewDomain {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{"error": "new domain already exists"})
			return
		}
	}

	// 查找旧域名站点
	targetIndex := -1
	for i, site := range cfg.StaticSites {
		if site.Domain == req.OldDomain {
			targetIndex = i
			break
		}
	}

	if targetIndex < 0 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
		return
	}

	// 更新域名
	cfg.StaticSites[targetIndex].Domain = req.NewDomain

	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
		return
	}

	s.log.Infof("Renamed static site from %s to %s", req.OldDomain, req.NewDomain)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"site":    newStaticSiteAPIResponse(s.config.StaticSites[targetIndex]),
	})
}

// handleAPIPHPSitesRename 重命名PHP站点域名
func (s *Server) handleAPIPHPSitesRename(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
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

	// 检查新域名是否已存在
	for _, site := range cfg.PHPSites {
		if site.Domain == req.NewDomain {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{"error": "new domain already exists"})
			return
		}
	}

	// 查找旧域名站点
	targetIndex := -1
	for i, site := range cfg.PHPSites {
		if site.Domain == req.OldDomain {
			targetIndex = i
			break
		}
	}

	if targetIndex < 0 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]string{"error": "site not found"})
		return
	}

	// 更新域名
	cfg.PHPSites[targetIndex].Domain = req.NewDomain

	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "failed to save config"})
		return
	}

	s.log.Infof("Renamed PHP site from %s to %s", req.OldDomain, req.NewDomain)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"site":    s.config.PHPSites[targetIndex],
	})
}
