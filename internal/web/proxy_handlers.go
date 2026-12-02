package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/xurenlu/sslcat/internal/config"
)

// 代理管理

// errLegacyFormRuleIndexStale 表示候选配置中的规则索引已失效（对应的规则可能已被并发删除）。
var errLegacyFormRuleIndexStale = errors.New("proxy rule index out of range")

// cloneConfigForLegacyForm 为旧版表单创建独立的配置编辑副本。
func (s *Server) cloneConfigForLegacyForm() (*config.Config, error) {
	return cloneConfigForMutate(s.config)
}

// publishLegacyFormProxyRules 把保存成功的候选规则发布到运行配置，并同步 proxy.Manager。
// 发布目标是运行配置本身（保持 main 中共享的 *config.Config 指针不变），
// 发布之后候选对象不再被修改，符合 proxy.Manager 对配置快照只读的约定。
func (s *Server) publishLegacyFormProxyRules(candidate *config.Config) {
	s.updateConfigLocked(candidate)
	if s.proxyManager != nil {
		if err := s.proxyManager.Reload(candidate); err != nil {
			s.log.Warnf("Proxy reload after proxy rule save: %v", err)
		}
	}
}

// applyLegacyFormConfigEdit 在锁内以候选配置执行“修改 → 保存 → 发布”。
// mutate 只允许操作候选副本；只有 Save 成功后才调用 publish，
// 保存失败时运行配置与代理管理器都保持原样。
func (s *Server) applyLegacyFormConfigEdit(mutate func(candidate *config.Config) error, publish func(candidate *config.Config)) error {
	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := s.cloneConfigForLegacyForm()
	if err != nil {
		return err
	}
	if err := mutate(candidate); err != nil {
		return err
	}
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		return err
	}
	publish(candidate)
	return nil
}

// writeLegacyFormSaveError 统一输出旧版表单保存失败的结果：索引失效仍按无效输入返回 400，
// 其余保存失败明确返回 500（原代码忽略保存错误）。
func (s *Server) writeLegacyFormSaveError(w http.ResponseWriter, action string, err error) {
	if errors.Is(err, errLegacyFormRuleIndexStale) {
		http.Error(w, "invalid rule index", http.StatusBadRequest)
		return
	}
	s.log.Errorf("Failed to %s proxy rule: %v", action, err)
	http.Error(w, "failed to save proxy rule: "+err.Error(), http.StatusInternalServerError)
}

// snapshotLegacyFormProxyRules 复制当前代理规则切片，避免与并发发布操作交错读取。
func (s *Server) snapshotLegacyFormProxyRules() []config.ProxyRule {
	s.configEditMu.Lock()
	rules := s.config.Proxy.Rules
	snapshot := make([]config.ProxyRule, len(rules))
	copy(snapshot, rules)
	s.configEditMu.Unlock()
	return snapshot
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	// 检测并设置语言
	lang := s.detectLanguage(r)
	s.translator.SetLanguage(lang)

	// 获取所有代理规则（快照，避免与并发发布交错）
	rules := s.snapshotLegacyFormProxyRules()

	data := map[string]interface{}{
		"AdminPrefix": s.currentConfig().AdminPrefix,
		"Rules":       rules,
	}

	// 这里需要创建代理管理模板
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateProxyManagementHTML(data)
	w.Write([]byte(html))
}

func (s *Server) handleProxyAdd(w http.ResponseWriter, r *http.Request) {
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
			var authSessionTimeout int = 3600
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
					if n, err := strconv.Atoi(v); err == nil && n >= 300 {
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

			// 在配置副本上追加规则，保存成功后才发布到运行配置并同步 proxy.Manager。
			// 保存失败时运行配置不会出现该规则，也不会触发证书预取。
			if err := s.applyLegacyFormConfigEdit(func(candidate *config.Config) error {
				candidate.Proxy.Rules = append(candidate.Proxy.Rules, newRule)
				return nil
			}, s.publishLegacyFormProxyRules); err != nil {
				s.writeLegacyFormSaveError(w, "add", err)
				return
			}

			// 保存成功后才异步尝试为该域名预取/申请证书（若启用 ACME），避免阻塞 HTTP 响应
			if s.sslManager != nil {
				go func(d string) {
					if err := s.sslManager.EnsureDomainCert(d); err != nil {
						s.log.Warnf("Failed to prefetch certificate %s: %v", d, err)
					}
				}(domain)
			}

			// 重定向回代理管理页面
			http.Redirect(w, r, s.currentConfig().AdminPrefix+"/proxy", http.StatusFound)
			return
		}
	}

	// 显示添加表单
	data := map[string]interface{}{
		"AdminPrefix": s.currentConfig().AdminPrefix,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateProxyAddHTML(data)
	w.Write([]byte(html))
}

func (s *Server) handleProxyEdit(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	indexStr := r.URL.Query().Get("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil || index < 0 || index >= len(s.currentConfig().Proxy.Rules) {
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
			authEnabled := r.FormValue("auth_enabled") == "on"

			// 所有字段先写入配置副本，保存成功后才发布；
			// 保存失败时运行配置保持原样。
			err = s.applyLegacyFormConfigEdit(func(candidate *config.Config) error {
				if index >= len(candidate.Proxy.Rules) {
					return errLegacyFormRuleIndexStale
				}
				rule := &candidate.Proxy.Rules[index]
				rule.Domain = domain
				rule.Target = target
				rule.Enabled = enabled
				rule.SSLOnly = sslOnly
				rule.OptimizeHostHeader = optimizeHostHeader
				rule.CDNEnabled = r.FormValue("cdn_enabled") == "on"
				rule.CDNPreset = r.FormValue("cdn_preset")
				if v := strings.TrimSpace(r.FormValue("cdn_ttl_seconds")); v != "" {
					if n, err := strconv.Atoi(v); err == nil && n >= 0 {
						rule.CDNDefaultTTLSeconds = n
					}
				} else {
					rule.CDNDefaultTTLSeconds = 0
				}

				// 更新云存储配置字段
				rule.CloudStorageType = r.FormValue("cloud_storage_type")
				rule.CloudStorageRegion = r.FormValue("cloud_storage_region")
				rule.CloudStorageBucket = r.FormValue("cloud_storage_bucket")
				rule.CloudStorageEndpoint = r.FormValue("cloud_storage_endpoint")
				rule.CloudStoragePath = r.FormValue("cloud_storage_path")
				rule.CloudStorageAccessKey = r.FormValue("cloud_storage_access_key")
				rule.CloudStorageSecretKey = r.FormValue("cloud_storage_secret_key")

				// 处理访问控制字段
				rule.AuthEnabled = authEnabled

				if authEnabled {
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

					rule.AuthUsers = authUsers

					// 会话超时时间
					if v := strings.TrimSpace(r.FormValue("auth_session_timeout")); v != "" {
						if n, err := strconv.Atoi(v); err == nil && n >= 300 {
							rule.AuthSessionTimeout = n
						} else {
							rule.AuthSessionTimeout = 3600 // 默认1小时
						}
					} else {
						rule.AuthSessionTimeout = 3600
					}

					// Cookie域名
					rule.AuthCookieDomain = strings.TrimSpace(r.FormValue("auth_cookie_domain"))
					if rule.AuthCookieDomain == "" {
						rule.AuthCookieDomain = domain
					}
				} else {
					// 未开启认证时清空相关字段
					rule.AuthUsers = nil
					rule.AuthSessionTimeout = 0
					rule.AuthCookieDomain = ""
				}

				return nil
			}, s.publishLegacyFormProxyRules)
			if err != nil {
				s.writeLegacyFormSaveError(w, "update", err)
				return
			}

			// 非配置副作用：原代码在保存前就清理该域名的认证会话，
			// 这里改为保存成功后再清理，避免保存失败时运行会话被提前清空。
			if !authEnabled && s.proxyAuthManager != nil {
				s.proxyAuthManager.ClearDomainSessions(domain)
			}

			// 保存成功后才异步尝试为该域名预取/申请证书（若启用 ACME），避免阻塞 HTTP 响应
			if s.sslManager != nil {
				go func(d string) {
					if err := s.sslManager.EnsureDomainCert(d); err != nil {
						s.log.Warnf("Failed to prefetch certificate %s: %v", d, err)
					}
				}(domain)
			}

			// 重定向回代理管理页面
			http.Redirect(w, r, s.currentConfig().AdminPrefix+"/proxy", http.StatusFound)
			return
		}
	}

	// 显示编辑表单（读取快照，避免与并发发布交错导致索引越界）
	rules := s.snapshotLegacyFormProxyRules()
	if index < 0 || index >= len(rules) {
		http.Error(w, "invalid rule index", http.StatusBadRequest)
		return
	}
	rule := rules[index]
	data := map[string]interface{}{
		"AdminPrefix": s.currentConfig().AdminPrefix,
		"Rule":        rule,
		"Index":       index,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateProxyEditHTML(data)
	w.Write([]byte(html))
}

func (s *Server) handleProxyDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	indexStr := r.URL.Query().Get("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil || index < 0 || index >= len(s.currentConfig().Proxy.Rules) {
		http.Error(w, "invalid rule index", http.StatusBadRequest)
		return
	}

	// 在配置副本上删除规则，保存成功后才发布到运行配置并同步 proxy.Manager；
	// 保存失败时运行配置仍保留该规则。
	err = s.applyLegacyFormConfigEdit(func(candidate *config.Config) error {
		if index >= len(candidate.Proxy.Rules) {
			return errLegacyFormRuleIndexStale
		}
		candidate.Proxy.Rules = append(candidate.Proxy.Rules[:index], candidate.Proxy.Rules[index+1:]...)
		return nil
	}, s.publishLegacyFormProxyRules)
	if err != nil {
		s.writeLegacyFormSaveError(w, "delete", err)
		return
	}

	// 重定向回代理管理页面
	http.Redirect(w, r, s.currentConfig().AdminPrefix+"/proxy", http.StatusFound)
}
