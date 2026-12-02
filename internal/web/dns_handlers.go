package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/xurenlu/sslcat/internal/config"
)

// handleDNS 显示DNS配置管理页面
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	// 检测并设置语言
	lang := s.detectLanguage(r)
	s.translator.SetLanguage(lang)

	data := map[string]interface{}{
		"AdminPrefix":      s.currentConfig().AdminPrefix,
		"Providers":        s.currentConfig().SSL.DNSProviders,
		"DefaultProvider":  s.currentConfig().SSL.DefaultDNSProvider,
		"ChallengeMethods": s.currentConfig().SSL.ChallengeMethods,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateDNSManagementHTML(data)
	w.Write([]byte(html))
}

// handleDNSAdd 显示添加DNS服务商页面
func (s *Server) handleDNSAdd(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method == "POST" {
		// 处理添加DNS服务商
		if s.handleDNSAddPost(w, r) {
			return
		}
	}

	// 显示添加表单
	data := map[string]interface{}{
		"AdminPrefix": s.currentConfig().AdminPrefix,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateDNSAddHTML(data)
	w.Write([]byte(html))
}

// handleDNSAddPost 在统一配置编辑事务中添加 DNS 服务商。
//
// 返回 true 表示已经写出响应（重定向或错误）；返回 false 表示表单未提交完整，
// 调用方应继续渲染添加页面。
func (s *Server) handleDNSAddPost(w http.ResponseWriter, r *http.Request) bool {
	name := strings.TrimSpace(r.FormValue("name"))
	providerType := strings.TrimSpace(r.FormValue("type"))
	if name == "" || providerType == "" {
		return false
	}

	enabled := r.FormValue("enabled") == "on"
	apiKey := strings.TrimSpace(r.FormValue("api_key"))
	apiSecret := strings.TrimSpace(r.FormValue("api_secret"))
	zoneID := strings.TrimSpace(r.FormValue("zone_id"))
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	priority := 0
	if v := strings.TrimSpace(r.FormValue("priority")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			priority = n
		}
	}

	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Errorf("Failed to clone config for DNS provider add: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return true
	}

	candidate.SSL.DNSProviders = append(candidate.SSL.DNSProviders, config.DNSProvider{
		Name:      name,
		Type:      providerType,
		Enabled:   enabled,
		APIKey:    apiKey,
		APISecret: apiSecret,
		ZoneID:    zoneID,
		Endpoint:  endpoint,
		Priority:  priority,
	})

	// 保存候选配置：失败时不改动运行配置
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		s.log.Errorf("Failed to save config for DNS provider add: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return true
	}

	// 持久化成功后才发布运行配置
	s.updateConfigLocked(candidate)

	// 重定向回DNS管理页面
	http.Redirect(w, r, candidate.AdminPrefix+"/dns", http.StatusFound)
	return true
}

// handleDNSEdit 显示编辑DNS服务商页面
func (s *Server) handleDNSEdit(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	indexStr := r.URL.Query().Get("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil {
		http.Error(w, "invalid provider index", http.StatusBadRequest)
		return
	}

	if r.Method == "POST" {
		// 处理编辑DNS服务商
		if s.handleDNSEditPost(w, r, index) {
			return
		}
	}

	// 显示编辑表单
	cfg := s.currentConfig()
	if index < 0 || index >= len(cfg.SSL.DNSProviders) {
		http.Error(w, "invalid provider index", http.StatusBadRequest)
		return
	}

	provider := cfg.SSL.DNSProviders[index]
	data := map[string]interface{}{
		"AdminPrefix": cfg.AdminPrefix,
		"Provider":    provider,
		"Index":       index,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateDNSEditHTML(data)
	w.Write([]byte(html))
}

// handleDNSEditPost 在统一配置编辑事务中更新 DNS 服务商。
//
// 返回 true 表示已经写出响应（重定向或错误）；返回 false 表示表单未提交完整，
// 调用方应继续渲染编辑页面。
func (s *Server) handleDNSEditPost(w http.ResponseWriter, r *http.Request, index int) bool {
	name := strings.TrimSpace(r.FormValue("name"))
	providerType := strings.TrimSpace(r.FormValue("type"))
	if name == "" || providerType == "" {
		return false
	}

	enabled := r.FormValue("enabled") == "on"
	apiKey := strings.TrimSpace(r.FormValue("api_key"))
	apiSecret := strings.TrimSpace(r.FormValue("api_secret"))
	zoneID := strings.TrimSpace(r.FormValue("zone_id"))
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	priority := 0
	if v := strings.TrimSpace(r.FormValue("priority")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			priority = n
		}
	}

	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Errorf("Failed to clone config for DNS provider edit: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return true
	}

	if index < 0 || index >= len(candidate.SSL.DNSProviders) {
		http.Error(w, "invalid provider index", http.StatusBadRequest)
		return true
	}

	candidate.SSL.DNSProviders[index].Name = name
	candidate.SSL.DNSProviders[index].Type = providerType
	candidate.SSL.DNSProviders[index].Enabled = enabled
	candidate.SSL.DNSProviders[index].APIKey = apiKey
	candidate.SSL.DNSProviders[index].APISecret = apiSecret
	candidate.SSL.DNSProviders[index].ZoneID = zoneID
	candidate.SSL.DNSProviders[index].Endpoint = endpoint
	candidate.SSL.DNSProviders[index].Priority = priority

	// 保存候选配置：失败时不改动运行配置
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		s.log.Errorf("Failed to save config for DNS provider edit: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return true
	}

	// 持久化成功后才发布运行配置
	s.updateConfigLocked(candidate)

	// 重定向回DNS管理页面
	http.Redirect(w, r, candidate.AdminPrefix+"/dns", http.StatusFound)
	return true
}

// handleDNSDelete 删除DNS服务商
func (s *Server) handleDNSDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	indexStr := r.URL.Query().Get("index")
	index, err := strconv.Atoi(indexStr)
	if err != nil {
		http.Error(w, "invalid provider index", http.StatusBadRequest)
		return
	}

	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Errorf("Failed to clone config for DNS provider delete: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return
	}

	if index < 0 || index >= len(candidate.SSL.DNSProviders) {
		http.Error(w, "invalid provider index", http.StatusBadRequest)
		return
	}

	// 删除服务商
	deletedProvider := candidate.SSL.DNSProviders[index]
	candidate.SSL.DNSProviders = append(candidate.SSL.DNSProviders[:index], candidate.SSL.DNSProviders[index+1:]...)

	// 如果删除的是默认服务商，清空默认设置
	if candidate.SSL.DefaultDNSProvider == deletedProvider.Name {
		candidate.SSL.DefaultDNSProvider = ""
	}

	// 保存候选配置：失败时不改动运行配置
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		s.log.Errorf("Failed to save config for DNS provider delete: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return
	}

	// 持久化成功后才发布运行配置
	s.updateConfigLocked(candidate)

	// 重定向回DNS管理页面
	http.Redirect(w, r, candidate.AdminPrefix+"/dns", http.StatusFound)
}

// handleDNSConfig 显示DNS全局配置页面
func (s *Server) handleDNSConfig(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method == "POST" {
		// 处理DNS全局配置
		s.handleDNSConfigPost(w, r)
		return
	}

	// 显示配置表单
	data := map[string]interface{}{
		"AdminPrefix":      s.currentConfig().AdminPrefix,
		"DefaultProvider":  s.currentConfig().SSL.DefaultDNSProvider,
		"ChallengeMethods": s.currentConfig().SSL.ChallengeMethods,
		"Providers":        s.currentConfig().SSL.DNSProviders,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	html := s.generateDNSConfigHTML(data)
	w.Write([]byte(html))
}

// handleDNSConfigPost 在统一配置编辑事务中保存 DNS 全局配置。
func (s *Server) handleDNSConfigPost(w http.ResponseWriter, r *http.Request) {
	defaultProvider := strings.TrimSpace(r.FormValue("default_provider"))
	challengeMethods := r.Form["challenge_methods"]

	// 验证挑战方法
	validMethods := []string{"http-01", "dns-01"}
	var validChallengeMethods []string
	for _, method := range challengeMethods {
		for _, validMethod := range validMethods {
			if method == validMethod {
				validChallengeMethods = append(validChallengeMethods, method)
				break
			}
		}
	}

	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Errorf("Failed to clone config for DNS configuration update: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return
	}

	candidate.SSL.DefaultDNSProvider = defaultProvider
	candidate.SSL.ChallengeMethods = validChallengeMethods

	// 保存候选配置：失败时不改动运行配置
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		s.log.Errorf("Failed to save config for DNS configuration update: %v", err)
		http.Error(w, "failed to save config", http.StatusInternalServerError)
		return
	}

	// 持久化成功后才发布运行配置
	s.updateConfigLocked(candidate)

	// 重定向回DNS管理页面
	http.Redirect(w, r, candidate.AdminPrefix+"/dns", http.StatusFound)
}
