package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/xurenlu/sslcat/internal/config"
)

// 代理管理

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.checkAuth(w, r) {
		return
	}

	// 检测并设置语言
	lang := s.detectLanguage(r)
	s.translator.SetLanguage(lang)

	// 获取所有代理规则
	rules := cfg.Proxy.Rules

	data := map[string]interface{}{
		"AdminPrefix": cfg.AdminPrefix,
		"Rules":       rules,
	}

	// 这里需要创建代理管理模板
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateProxyManagementHTML(data)
	w.Write([]byte(html))
}

func (s *Server) handleProxyAdd(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method == "POST" {
		// 处理添加代理规则
		domain := r.FormValue("domain")
		target := r.FormValue("target")

		if domain != "" && target != "" {
			// 添加新规则到配置
			enabled := r.FormValue("enabled") == "on"
			sslOnly := r.FormValue("ssl_only") == "on"
			optimizeHostHeader := r.FormValue("optimize_host_header") == "on"
			cdnEnabled := r.FormValue("cdn_enabled") == "on"
			cdnPreset := r.FormValue("cdn_preset")
			cdnTTL := 0
			if v := strings.TrimSpace(r.FormValue("cdn_ttl_seconds")); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					cdnTTL = n
				}
			}

			// 处理云存储配置字段
			cloudStorageType := r.FormValue("cloud_storage_type")
			cloudStorageRegion := r.FormValue("cloud_storage_region")
			cloudStorageBucket := r.FormValue("cloud_storage_bucket")
			cloudStorageEndpoint := r.FormValue("cloud_storage_endpoint")
			cloudStoragePath := r.FormValue("cloud_storage_path")
			cloudStorageAccessKey := r.FormValue("cloud_storage_access_key")
			cloudStorageSecretKey := r.FormValue("cloud_storage_secret_key")

			// 处理访问控制字段
			authEnabled := r.FormValue("auth_enabled") == "on"
			var authUsers []config.ProxyAuthUser
			var authSessionTimeout int = config.DefaultSiteAuthSessionTimeout
			var authCookieDomain string = domain

			if authEnabled {
				// 解析用户列表
				form := r.Form
				for key := range form {
					if strings.HasPrefix(key, "auth_users[") && strings.HasSuffix(key, "][username]") {
						// 提取索引
						indexStart := strings.Index(key, "[") + 1
						indexEnd := strings.Index(key, "]")
						if indexStart > 0 && indexEnd > indexStart {
							userIndex := key[indexStart:indexEnd]
							usernameKey := "auth_users[" + userIndex + "][username]"
							passwordKey := "auth_users[" + userIndex + "][password]"

							username := strings.TrimSpace(r.FormValue(usernameKey))
							password := strings.TrimSpace(r.FormValue(passwordKey))

							if username != "" && password != "" {
								authUsers = append(authUsers, config.ProxyAuthUser{
									Username: username,
									Password: password,
								})
							}
						}
					}
				}

				// 会话超时时间
				if v := strings.TrimSpace(r.FormValue("auth_session_timeout")); v != "" {
					if n, err := strconv.Atoi(v); err == nil && n >= config.MinSiteAuthSessionTimeout {
						authSessionTimeout = n
					}
				}

				// Cookie域名
				if v := strings.TrimSpace(r.FormValue("auth_cookie_domain")); v != "" {
					authCookieDomain = v
				}
			}

			newRule := config.ProxyRule{
				Domain:               domain,
				Target:               target,
				Enabled:              enabled,
				SSLOnly:              sslOnly,
				OptimizeHostHeader:   optimizeHostHeader,
				CDNEnabled:           cdnEnabled,
				CDNPreset:            cdnPreset,
				CDNDefaultTTLSeconds: cdnTTL,
				// 云存储配置字段
				CloudStorageType:      cloudStorageType,
				CloudStorageRegion:    cloudStorageRegion,
				CloudStorageBucket:    cloudStorageBucket,
				CloudStorageEndpoint:  cloudStorageEndpoint,
				CloudStoragePath:      cloudStoragePath,
				CloudStorageAccessKey: cloudStorageAccessKey,
				CloudStorageSecretKey: cloudStorageSecretKey,
				// 访问控制字段
				AuthEnabled:        authEnabled,
				AuthUsers:          authUsers,
				AuthSessionTimeout: authSessionTimeout,
				AuthCookieDomain:   authCookieDomain,
			}
			cfg.Proxy.Rules = append(cfg.Proxy.Rules, newRule)

			// 保存配置
			if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
				s.log.Errorf("\u4fdd\u5b58\u914d\u7f6e\u5931\u8d25: %v", err)
			}

			// 异步尝试为该域名预取/申请证书（若启用 ACME），避免阻塞 HTTP 响应
			if s.sslManager != nil {
				go func(d string) {
					if err := s.sslManager.EnsureDomainCert(d); err != nil {
						s.log.Warnf("Failed to prefetch certificate %s: %v", d, err)
					}
				}(domain)
			}

			// 重定向回代理管理页面
			http.Redirect(w, r, s.config.AdminPrefix+"/proxy", http.StatusFound)
			return
		}
	}

	// 显示添加表单
	data := map[string]interface{}{
		"AdminPrefix": s.config.AdminPrefix,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateProxyAddHTML(data)
	w.Write([]byte(html))
}

func (s *Server) handleProxyEdit(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.checkAuth(w, r) {
		return
	}

	indexStr := r.URL.Query().Get("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil || index < 0 || index >= len(cfg.Proxy.Rules) {
		http.Error(w, "invalid rule index", http.StatusBadRequest)
		return
	}

	if r.Method == "POST" {
		// 处理编辑代理规则
		domain := r.FormValue("domain")
		target := r.FormValue("target")
		enabled := r.FormValue("enabled") == "on"
		sslOnly := r.FormValue("ssl_only") == "on"
		optimizeHostHeader := r.FormValue("optimize_host_header") == "on"

		if domain != "" && target != "" {
			cfg.Proxy.Rules[index].Domain = domain
			cfg.Proxy.Rules[index].Target = target
			cfg.Proxy.Rules[index].Enabled = enabled
			cfg.Proxy.Rules[index].SSLOnly = sslOnly
			cfg.Proxy.Rules[index].OptimizeHostHeader = optimizeHostHeader
			cfg.Proxy.Rules[index].CDNEnabled = r.FormValue("cdn_enabled") == "on"
			cfg.Proxy.Rules[index].CDNPreset = r.FormValue("cdn_preset")
			if v := strings.TrimSpace(r.FormValue("cdn_ttl_seconds")); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					cfg.Proxy.Rules[index].CDNDefaultTTLSeconds = n
				}
			} else {
				cfg.Proxy.Rules[index].CDNDefaultTTLSeconds = 0
			}

			// 更新云存储配置字段
			cfg.Proxy.Rules[index].CloudStorageType = r.FormValue("cloud_storage_type")
			cfg.Proxy.Rules[index].CloudStorageRegion = r.FormValue("cloud_storage_region")
			cfg.Proxy.Rules[index].CloudStorageBucket = r.FormValue("cloud_storage_bucket")
			cfg.Proxy.Rules[index].CloudStorageEndpoint = r.FormValue("cloud_storage_endpoint")
			cfg.Proxy.Rules[index].CloudStoragePath = r.FormValue("cloud_storage_path")
			cfg.Proxy.Rules[index].CloudStorageAccessKey = r.FormValue("cloud_storage_access_key")
			cfg.Proxy.Rules[index].CloudStorageSecretKey = r.FormValue("cloud_storage_secret_key")

			// 处理访问控制字段
			cfg.Proxy.Rules[index].AuthEnabled = r.FormValue("auth_enabled") == "on"

			if cfg.Proxy.Rules[index].AuthEnabled {
				// 解析用户列表
				var authUsers []config.ProxyAuthUser
				form := r.Form

				for key := range form {
					if strings.HasPrefix(key, "auth_users[") && strings.HasSuffix(key, "][username]") {
						// 提取索引
						indexStart := strings.Index(key, "[") + 1
						indexEnd := strings.Index(key, "]")
						if indexStart > 0 && indexEnd > indexStart {
							userIndex := key[indexStart:indexEnd]
							usernameKey := "auth_users[" + userIndex + "][username]"
							passwordKey := "auth_users[" + userIndex + "][password]"

							username := strings.TrimSpace(r.FormValue(usernameKey))
							password := strings.TrimSpace(r.FormValue(passwordKey))

							if username != "" && password != "" {
								authUsers = append(authUsers, config.ProxyAuthUser{
									Username: username,
									Password: password,
								})
							}
						}
					}
				}

				cfg.Proxy.Rules[index].AuthUsers = authUsers

				// 会话超时时间
				if v := strings.TrimSpace(r.FormValue("auth_session_timeout")); v != "" {
					if n, err := strconv.Atoi(v); err == nil && n >= config.MinSiteAuthSessionTimeout {
						cfg.Proxy.Rules[index].AuthSessionTimeout = n
					} else {
						cfg.Proxy.Rules[index].AuthSessionTimeout = config.DefaultSiteAuthSessionTimeout
					}
				} else {
					cfg.Proxy.Rules[index].AuthSessionTimeout = config.DefaultSiteAuthSessionTimeout
				}

				// Cookie域名
				cfg.Proxy.Rules[index].AuthCookieDomain = strings.TrimSpace(r.FormValue("auth_cookie_domain"))
				if cfg.Proxy.Rules[index].AuthCookieDomain == "" {
					cfg.Proxy.Rules[index].AuthCookieDomain = domain
				}
			} else {
				// 未开启认证时清空相关字段
				cfg.Proxy.Rules[index].AuthUsers = nil
				cfg.Proxy.Rules[index].AuthSessionTimeout = 0
				cfg.Proxy.Rules[index].AuthCookieDomain = ""

				// 清除该域名的所有会话，确保禁用访问控制后立即生效
				if s.proxyAuthManager != nil {
					s.proxyAuthManager.ClearDomainSessions(domain)
				}
			}

			// 保存配置
			if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
				s.log.Errorf("\u4fdd\u5b58\u914d\u7f6e\u5931\u8d25: %v", err)
			}

			// 异步尝试为该域名预取/申请证书（若启用 ACME），避免阻塞 HTTP 响应
			if s.sslManager != nil {
				go func(d string) {
					if err := s.sslManager.EnsureDomainCert(d); err != nil {
						s.log.Warnf("Failed to prefetch certificate %s: %v", d, err)
					}
				}(domain)
			}

			// 重定向回代理管理页面
			http.Redirect(w, r, s.config.AdminPrefix+"/proxy", http.StatusFound)
			return
		}
	}

	// 显示编辑表单
	rule := cfg.Proxy.Rules[index]
	data := map[string]interface{}{
		"AdminPrefix": s.config.AdminPrefix,
		"Rule":        rule,
		"Index":       index,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateProxyEditHTML(data)
	w.Write([]byte(html))
}

func (s *Server) handleProxyDelete(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.checkAuth(w, r) {
		return
	}

	indexStr := r.URL.Query().Get("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil || index < 0 || index >= len(cfg.Proxy.Rules) {
		http.Error(w, "invalid rule index", http.StatusBadRequest)
		return
	}

	// 删除规则
	cfg.Proxy.Rules = append(cfg.Proxy.Rules[:index], cfg.Proxy.Rules[index+1:]...)

	// 保存配置
	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		s.log.Errorf("\u4fdd\u5b58\u914d\u7f6e\u5931\u8d25: %v", err)
	}

	// 重定向回代理管理页面
	http.Redirect(w, r, s.config.AdminPrefix+"/proxy", http.StatusFound)
}
