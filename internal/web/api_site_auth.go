package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xurenlu/sslcat/internal/config"
)

// enforceSiteAuth 对代理规则、静态站点或 PHP 站点执行统一访问控制。
// 返回 true 表示已认证（允许放行）；返回 false 表示已响应登录页或重定向（调用方应中止后续处理）。
func (s *Server) enforceSiteAuth(w http.ResponseWriter, r *http.Request, authCfg *config.SiteAuthConfig) bool {
	if authCfg == nil || !authCfg.AuthEnabled {
		return true
	}
	if s.proxyAuthManager == nil {
		return true
	}
	if s.proxyAuthManager.CheckAndRefreshSiteAuth(w, r, authCfg) {
		return true
	}
	if s.proxyAuthManager.ProcessSiteLogin(w, r, authCfg) {
		return false
	}
	s.proxyAuthManager.ShowSiteLoginPage(w, r, authCfg, "")
	return false
}

// resolveSiteAuthConfigForHost 按与 proxyMiddleware 一致的优先级查找当前域名启用的访问控制配置。
func (s *Server) resolveSiteAuthConfigForHost(host string) *config.SiteAuthConfig {
	normHost := normalizeSiteDomain(host)
	if normHost == "" {
		return nil
	}
	cfg := s.configSnapshot()

	for i := range cfg.PHPSites {
		site := &cfg.PHPSites[i]
		if site.Enabled && strings.EqualFold(site.Domain, normHost) && site.AuthEnabled {
			return site.AccessControlConfig()
		}
	}
	for i := range cfg.StaticSites {
		site := &cfg.StaticSites[i]
		if site.Enabled && strings.EqualFold(site.Domain, normHost) && site.AuthEnabled {
			return site.AccessControlConfig()
		}
	}
	if s.proxyManager != nil {
		if rule := s.proxyManager.GetProxyConfig(normHost); rule != nil && rule.Enabled && rule.AuthEnabled {
			return rule.AccessControlConfig()
		}
	}
	for i := range cfg.Proxy.Rules {
		rule := &cfg.Proxy.Rules[i]
		if rule.Enabled && strings.EqualFold(rule.Domain, normHost) && rule.AuthEnabled {
			return rule.AccessControlConfig()
		}
	}
	return nil
}

// handleSiteAuthEndpoint 处理挂在站点域名下的 /__sslcat_auth/ 认证与指纹绑定端点。
func (s *Server) handleSiteAuthEndpoint(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, siteAuthPathPrefix) {
		return false
	}
	if s.proxyAuthManager == nil {
		return false
	}

	subPath := strings.TrimPrefix(r.URL.Path, siteAuthPathPrefix)
	switch subPath {
	case "logout":
		s.proxyAuthManager.LogoutUser(w, r, normalizeSiteDomain(r.Host))
		return true
	case "webauthn/enroll":
		s.handleSiteWebAuthnEnrollPage(w, r)
		return true
	case "webauthn/register/begin":
		s.handleSiteWebAuthnRegisterBegin(w, r)
		return true
	case "webauthn/register/finish":
		s.handleSiteWebAuthnRegisterFinish(w, r)
		return true
	case "webauthn/login/begin":
		s.handleSiteWebAuthnLoginBegin(w, r)
		return true
	case "webauthn/login/finish":
		s.handleSiteWebAuthnLoginFinish(w, r)
		return true
	default:
		return false
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   msg,
	})
}

func (s *Server) handleSiteWebAuthnEnrollPage(w http.ResponseWriter, r *http.Request) {
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		http.Error(w, "站点 WebAuthn 存储未初始化", http.StatusServiceUnavailable)
		return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	tok, ok := store.GetEnrollToken(token)
	if !ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>绑定链接无效</title><style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f7fafc;color:#2d3748;}.box{background:#fff;padding:2rem;border-radius:10px;box-shadow:0 4px 12px rgba(0,0,0,.08);max-width:420px;text-align:center;}h2{margin-top:0;color:#c53030;}</style></head><body><div class="box"><h2>绑定链接无效或已过期</h2><p>请返回 SSLcat 管理面板重新生成指纹 / Passkey 绑定链接。</p></div></body></html>`))
		return
	}

	reqHost := normalizeSiteDomain(r.Host)
	if reqHost != "" && !strings.EqualFold(reqHost, tok.Domain) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>域名不匹配</title><style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f7fafc;color:#2d3748;}.box{background:#fff;padding:2rem;border-radius:10px;box-shadow:0 4px 12px rgba(0,0,0,.08);max-width:440px;text-align:center;}h2{margin-top:0;color:#c53030;}</style></head><body><div class="box"><h2>域名不匹配</h2><p>此绑定链接仅适用于 <strong>%s</strong>，当前访问的是 <strong>%s</strong>。</p></div></body></html>`, html.EscapeString(tok.Domain), html.EscapeString(reqHost))
		return
	}

	s.proxyAuthManager.ShowWebAuthnEnrollPage(w, r, tok)
}

func (s *Server) handleSiteWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	var req struct {
		Token      string `json:"token"`
		DeviceName string `json:"device_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效的请求数据")
		return
	}

	opts, sessionKey, err := store.BeginRegistration(r, req.Token, req.DeviceName)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":     true,
		"options":     opts,
		"session_key": sessionKey,
	})
}

func (s *Server) handleSiteWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	bodyBytes, err := s.readLimitedRequestBody(w, r, defaultJSONBodyLimit)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "读取请求体失败")
		return
	}

	var req struct {
		Token      string          `json:"token"`
		SessionKey string          `json:"session_key"`
		DeviceName string          `json:"device_name"`
		Response   json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}

	cred, err := store.FinishRegistration(r, req.Token, req.SessionKey, req.DeviceName, req.Response)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	authCfg := s.resolveSiteAuthConfigForHost(cred.Domain)
	webauthnActive := authCfg != nil && authCfg.AuthEnabled && authCfg.IsWebAuthnEnabled()

	s.log.Infof("站点 WebAuthn 指纹绑定成功: domain=%s, username=%q, device=%s, webauthn_active=%v", cred.Domain, cred.Username, cred.DeviceName, webauthnActive)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":         true,
		"credential":      cred,
		"webauthn_active": webauthnActive,
	})
}

func (s *Server) handleSiteWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	authCfg := s.resolveSiteAuthConfigForHost(r.Host)
	if authCfg == nil || !authCfg.AuthEnabled || !authCfg.IsWebAuthnEnabled() {
		writeJSONError(w, http.StatusForbidden, "当前站点未启用指纹/Passkey 登录")
		return
	}

	var req struct {
		Username string `json:"username"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	opts, sessionKey, err := store.BeginLogin(r, authCfg, req.Username)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":     true,
		"options":     opts,
		"session_key": sessionKey,
	})
}

func (s *Server) handleSiteWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	authCfg := s.resolveSiteAuthConfigForHost(r.Host)
	if authCfg == nil || !authCfg.AuthEnabled || !authCfg.IsWebAuthnEnabled() {
		writeJSONError(w, http.StatusForbidden, "当前站点未启用指纹/Passkey 登录")
		return
	}

	bodyBytes, err := s.readLimitedRequestBody(w, r, defaultJSONBodyLimit)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "读取请求体失败")
		return
	}

	var req struct {
		SessionKey string          `json:"session_key"`
		Response   json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}

	username, deviceName, err := store.FinishLogin(r, authCfg, req.SessionKey, req.Response)
	if err != nil {
		s.log.Warnf("站点 WebAuthn 指纹登录失败: domain=%s, err=%v", authCfg.Domain, err)
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}

	s.proxyAuthManager.CreateSiteSession(w, r, authCfg, username)
	s.log.Infof("站点 WebAuthn 指纹登录成功: domain=%s, user=%s, device=%s", authCfg.Domain, username, deviceName)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":     true,
		"username":    username,
		"device_name": deviceName,
	})
}

// =========================================================================
// 管理面板 API：站点访问控制指纹 / Passkey 管理
// =========================================================================

// handleAPISiteAuthWebAuthnCredentials 查询指定域名绑定的指纹凭证列表。
func (s *Server) handleAPISiteAuthWebAuthnCredentials(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, true) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	domain := normalizeSiteDomain(r.URL.Query().Get("domain"))
	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "domain parameter is required")
		return
	}

	creds, err := store.ListCredentials(domain)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if creds == nil {
		creds = []SiteWebAuthnCredential{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":     true,
		"domain":      domain,
		"credentials": creds,
	})
}

// handleAPISiteAuthWebAuthnEnrollToken 生成站点指纹一次性绑定链接。
func (s *Server) handleAPISiteAuthWebAuthnEnrollToken(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	var req struct {
		Domain     string `json:"domain"`
		Username   string `json:"username"`
		DeviceName string `json:"device_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	tok, err := store.CreateEnrollToken(req.Domain, req.Username, req.DeviceName)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	enrollPath := fmt.Sprintf("%swebauthn/enroll?token=%s", siteAuthPathPrefix, url.QueryEscape(tok.Token))
	enrollURL := s.buildSiteEnrollURL(r, tok.Domain, enrollPath)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":     true,
		"token":       tok.Token,
		"domain":      tok.Domain,
		"username":    tok.Username,
		"device_name": tok.DeviceName,
		"enroll_path": enrollPath,
		"enroll_url":  enrollURL,
		"expires_at":  tok.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) buildSiteEnrollURL(r *http.Request, domain, enrollPath string) string {
	cfg := s.configSnapshot()
	scheme := "https"
	if strings.EqualFold(domain, "localhost") && r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	} else if !cfg.Server.EnableHTTPS && r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}

	host := domain
	if cfg.Server.PortMode == "custom" && cfg.Server.CustomPort > 0 {
		port := cfg.Server.CustomPort
		if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
			host = fmt.Sprintf("%s:%d", domain, port)
		}
	} else if idx := strings.LastIndex(r.Host, ":"); idx != -1 {
		port := r.Host[idx+1:]
		if (scheme == "https" && port != "443") || (scheme == "http" && port != "80") {
			host = fmt.Sprintf("%s:%s", domain, port)
		}
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, enrollPath)
}

// handleAPISiteAuthWebAuthnDeleteCredential 删除指定域名的某个指纹凭证。
func (s *Server) handleAPISiteAuthWebAuthnDeleteCredential(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) {
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	store := s.proxyAuthManager.WebAuthnStore()
	if store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "站点 WebAuthn 存储未初始化")
		return
	}

	var req struct {
		Domain       string `json:"domain"`
		CredentialID string `json:"credential_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Domain) == "" || strings.TrimSpace(req.CredentialID) == "" {
		writeJSONError(w, http.StatusBadRequest, "domain and credential_id are required")
		return
	}

	if err := store.DeleteCredential(req.Domain, req.CredentialID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.log.Infof("已删除站点 WebAuthn 凭证: domain=%s, credential_id=%s", req.Domain, req.CredentialID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "指纹凭证已删除",
	})
}

// handleAPISiteAuthConfig 快速保存已存在站点（代理/静态/PHP）的访问控制配置，
// 避免用户在绑定指纹后未滚动到页面底部保存导致站点仍使用旧的登录方式。
func (s *Server) handleAPISiteAuthConfig(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) {
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		SiteType            string                 `json:"site_type"` // proxy | static | php
		Domain              string                 `json:"domain"`
		AuthEnabled         bool                   `json:"auth_enabled"`
		AuthUsers           []config.ProxyAuthUser `json:"auth_users,omitempty"`
		AuthSessionTimeout  int                    `json:"auth_session_timeout,omitempty"`
		AuthCookieDomain    string                 `json:"auth_cookie_domain,omitempty"`
		AuthRequireUsername *bool                  `json:"auth_require_username,omitempty"`
		AuthPasswordEnabled *bool                  `json:"auth_password_enabled,omitempty"`
		AuthWebAuthnEnabled bool                   `json:"auth_webauthn_enabled,omitempty"`
		AuthSessionSliding  *bool                  `json:"auth_session_sliding,omitempty"`
		AuthScope           string                 `json:"auth_scope,omitempty"`
		AuthPublicPaths     []string               `json:"auth_public_paths,omitempty"`
		AuthProtectedPaths  []string               `json:"auth_protected_paths,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "domain is required")
		return
	}

	siteAuth := &config.SiteAuthConfig{
		Domain:              domain,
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
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	siteType := strings.ToLower(strings.TrimSpace(req.SiteType))
	cfg := s.configSnapshot()
	found := false
	wasAuthEnabled := false
	isProxy := false

	applyToProxy := func() bool {
		for i := range cfg.Proxy.Rules {
			if strings.EqualFold(cfg.Proxy.Rules[i].Domain, domain) {
				wasAuthEnabled = cfg.Proxy.Rules[i].AuthEnabled
				cfg.Proxy.Rules[i].ApplyAccessControl(siteAuth)
				isProxy = true
				return true
			}
		}
		return false
	}
	applyToStatic := func() bool {
		for i := range cfg.StaticSites {
			if strings.EqualFold(cfg.StaticSites[i].Domain, domain) {
				wasAuthEnabled = cfg.StaticSites[i].AuthEnabled
				cfg.StaticSites[i].ApplyAccessControl(siteAuth)
				return true
			}
		}
		return false
	}
	applyToPHP := func() bool {
		for i := range cfg.PHPSites {
			if strings.EqualFold(cfg.PHPSites[i].Domain, domain) {
				wasAuthEnabled = cfg.PHPSites[i].AuthEnabled
				cfg.PHPSites[i].ApplyAccessControl(siteAuth)
				return true
			}
		}
		return false
	}

	switch siteType {
	case "proxy":
		found = applyToProxy()
	case "static":
		found = applyToStatic()
	case "php":
		found = applyToPHP()
	default:
		found = applyToProxy() || applyToStatic() || applyToPHP()
	}

	if !found {
		writeJSONError(w, http.StatusNotFound, "站点尚未创建，请先保存完整站点配置")
		return
	}

	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		s.log.Errorf("快速保存站点访问控制配置失败: domain=%s, err=%v", domain, err)
		writeJSONError(w, http.StatusInternalServerError, "保存配置失败: "+err.Error())
		return
	}

	if isProxy && s.proxyManager != nil {
		if err := s.proxyManager.Reload(s.config); err != nil {
			s.log.Warnf("快速保存访问控制后重载代理配置警告: %v", err)
		}
	}
	if wasAuthEnabled && !siteAuth.AuthEnabled && s.proxyAuthManager != nil {
		s.proxyAuthManager.ClearDomainSessions(domain)
	}

	s.log.Infof("已快速保存站点访问控制配置: domain=%s, type=%s, enabled=%v, req_user=%v, pwd=%v, webauthn=%v, timeout=%ds, sliding=%v",
		domain, siteType, siteAuth.AuthEnabled, siteAuth.IsRequireUsername(), siteAuth.IsPasswordEnabled(), siteAuth.IsWebAuthnEnabled(), siteAuth.EffectiveSessionTimeout(), siteAuth.IsSessionSliding())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":     true,
		"domain":      domain,
		"auth_config": siteAuth,
	})
}
