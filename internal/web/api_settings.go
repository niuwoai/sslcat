package web

import (
	"encoding/json"
	"fmt"
	"github.com/xurenlu/sslcat/internal/config"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xurenlu/sslcat/internal/notification"
)

// 通用响应结构
type APIResponse struct {
	Success bool        `json:"success"`
	Message string      `json:"message,omitempty"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
}

// 通用错误响应
func (s *Server) writeErrorResponse(w http.ResponseWriter, statusCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(APIResponse{
		Success: false,
		Error:   message,
	})
}

// 通用成功响应
func (s *Server) writeSuccessResponse(w http.ResponseWriter, data interface{}, message string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(APIResponse{
		Success: true,
		Message: message,
		Data:    data,
	})
}

// sendAdminPrefixChangeNotification 发送管理前缀变更通知
func (s *Server) sendAdminPrefixChangeNotification(oldPrefix, newPrefix string) {
	if s.notificationIntegrator == nil {
		return
	}

	notification := &notification.Notification{
		Type:    "admin_prefix_changed",
		Level:   notification.LevelInfo,
		Title:   "管理前缀已更改",
		Message: fmt.Sprintf("管理面板前缀已从 %s 更改为 %s。请使用新的URL访问管理面板。", oldPrefix, newPrefix),
		Details: map[string]any{
			"old_prefix": oldPrefix,
			"new_prefix": newPrefix,
		},
	}

	if err := s.notificationIntegrator.GetManager().Send(notification); err != nil {
		s.log.Errorf("发送前缀变更通知失败: %v", err)
	}
}

// handleAPISettingsPublic 获取公开的系统设置（登录页面使用，无需认证）
func (s *Server) handleAPISettingsPublic(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if r.Method != "GET" {
		s.writeErrorResponse(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// 只返回登录页面需要的公开配置信息
	settings := map[string]interface{}{
		"security": map[string]interface{}{
			"enable_captcha": cfg.Security.EnableCaptcha,
		},
		"totp_enabled":     cfg.Admin.EnableTOTP,
		"webauthn_enabled": s.webauthnManager != nil, // WebAuthn 是否可用
	}

	s.writeSuccessResponse(w, settings, "Public settings retrieved successfully")
}

// handleAPISettings 获取系统设置（需要认证）
func (s *Server) handleAPISettings(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.authorizeAPI(w, r, true) {
		return
	}

	if r.Method != "GET" {
		s.writeErrorResponse(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// 返回非敏感的配置信息
	settings := map[string]interface{}{
		"admin_prefix":                 cfg.AdminPrefix,
		"admin_username":               cfg.Admin.Username,
		"ssl_email":                    cfg.SSL.Email,
		"ssl_disable_self_signed":      cfg.SSL.DisableSelfSigned,
		"proxy_unmatched_behavior":     cfg.Proxy.UnmatchedBehavior,
		"proxy_unmatched_redirect_url": cfg.Proxy.UnmatchedRedirectURL,
		"proxy": map[string]interface{}{
			"default_response_header_timeout_sec": cfg.Proxy.DefaultResponseHeaderTimeoutSec,
			"max_idle_conns":                      cfg.Proxy.MaxIdleConns,
			"max_idle_conns_per_host":             cfg.Proxy.MaxIdleConnsPerHost,
			"max_conns_per_host":                  cfg.Proxy.MaxConnsPerHost,
		},
		"security": map[string]interface{}{
			"enable_captcha":    cfg.Security.EnableCaptcha,
			"enable_ddos":       cfg.Security.EnableDDOS,
			"enable_waf":        cfg.Security.EnableWAF,
			"enable_ua_filter":  cfg.Security.EnableUAFilter,
			"min_form_ms":       cfg.Security.MinFormMs,
			"max_attempts_5min": cfg.Security.MaxAttempts5Min,
			"max_attempts":      cfg.Security.MaxAttempts,
			"block_duration":    cfg.Security.BlockDurationStr,
		},
		"server": map[string]interface{}{
			"port":                     cfg.Server.Port,
			"enable_https":             cfg.Server.EnableHTTPS,
			"http2_enabled":            cfg.Server.HTTP2Enabled,
			"http3_enabled":            cfg.Server.HTTP3Enabled,
			"access_log_enabled":       cfg.Server.AccessLogEnabled,
			"access_log_path":          cfg.Server.AccessLogPath,
			"access_log_format":        cfg.Server.AccessLogFormat,
			"debug":                    cfg.Server.Debug,
			"log_level":                cfg.Server.LogLevel,
			"shared_cache_max_size_mb": cfg.Server.SharedCacheMaxSizeMB,
		},
		"ssl": map[string]interface{}{
			"email":               cfg.SSL.Email,
			"disable_self_signed": cfg.SSL.DisableSelfSigned,
			"auto_renew":          cfg.SSL.IsAutoRenewEnabled(),
		},
		"monitoring": map[string]interface{}{
			"enabled":                     cfg.Monitoring.Enabled,
			"memory_max_usage_percent":    cfg.Monitoring.MemoryMaxUsagePercent,
			"memory_release_cooldown_sec": cfg.Monitoring.MemoryReleaseCooldownSec,
		},
		"totp_enabled":     cfg.Admin.EnableTOTP,
		"webauthn_enabled": s.webauthnManager != nil, // WebAuthn 是否可用
		"server_info": map[string]interface{}{
			"version":    strings.TrimPrefix(s.version, "v"),
			"build_time": time.Now().Format("2006-01-02 15:04:05"),
		},
	}

	s.writeSuccessResponse(w, settings, "Settings retrieved successfully")
}

// handleAPISettingsUpdate 更新系统设置
func (s *Server) handleAPISettingsUpdate(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.authorizeAPI(w, r, false) { // 需要写权限
		return
	}

	if r.Method != "PUT" && r.Method != "POST" {
		s.writeErrorResponse(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		AdminPrefix               string `json:"admin_prefix,omitempty"`
		AdminUsername             string `json:"admin_username,omitempty"`
		SSLEmail                  string `json:"ssl_email,omitempty"`
		SSLDisableSelfSigned      *bool  `json:"ssl_disable_self_signed,omitempty"`
		ProxyUnmatchedBehavior    string `json:"proxy_unmatched_behavior,omitempty"`
		ProxyUnmatchedRedirectURL string `json:"proxy_unmatched_redirect_url,omitempty"`
		Security                  struct {
			EnableCaptcha  *bool `json:"enable_captcha,omitempty"`
			EnableDDOS     *bool `json:"enable_ddos,omitempty"`
			EnableWAF      *bool `json:"enable_waf,omitempty"`
			EnableUAFilter *bool `json:"enable_ua_filter,omitempty"`
			MinFormMs      *int  `json:"min_form_ms,omitempty"`
		} `json:"security,omitempty"`
		Server struct {
			SharedCacheMaxSizeMB *int `json:"shared_cache_max_size_mb,omitempty"`
		} `json:"server,omitempty"`
		Monitoring struct {
			MemoryMaxUsagePercent    *float64 `json:"memory_max_usage_percent,omitempty"`
			MemoryReleaseCooldownSec *int     `json:"memory_release_cooldown_sec,omitempty"`
		} `json:"monitoring,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	// 记录旧前缀用于路由重建
	oldPrefix := cfg.AdminPrefix
	sharedCacheChanged := false
	memoryOptionsChanged := false
	sslConfigChanged := false
	proxyConfigChanged := false
	securityConfigChanged := false

	// 更新配置（只更新提供的字段）
	if req.AdminPrefix != "" {
		cfg.AdminPrefix = req.AdminPrefix
	}
	if req.AdminUsername != "" {
		cfg.Admin.Username = req.AdminUsername
	}
	if req.SSLEmail != "" {
		cfg.SSL.Email = req.SSLEmail
		sslConfigChanged = true
	}
	if req.SSLDisableSelfSigned != nil {
		cfg.SSL.DisableSelfSigned = *req.SSLDisableSelfSigned
		sslConfigChanged = true
	}
	if req.ProxyUnmatchedBehavior != "" {
		cfg.Proxy.UnmatchedBehavior = req.ProxyUnmatchedBehavior
		proxyConfigChanged = true
	}
	if req.ProxyUnmatchedRedirectURL != "" {
		cfg.Proxy.UnmatchedRedirectURL = req.ProxyUnmatchedRedirectURL
		proxyConfigChanged = true
	}

	// 安全设置
	if req.Security.EnableCaptcha != nil {
		cfg.Security.EnableCaptcha = *req.Security.EnableCaptcha
		securityConfigChanged = true
	}
	if req.Security.EnableDDOS != nil {
		cfg.Security.EnableDDOS = *req.Security.EnableDDOS
		securityConfigChanged = true
	}
	if req.Security.EnableWAF != nil {
		cfg.Security.EnableWAF = *req.Security.EnableWAF
		securityConfigChanged = true
	}
	if req.Security.EnableUAFilter != nil {
		cfg.Security.EnableUAFilter = *req.Security.EnableUAFilter
		securityConfigChanged = true
	}
	if req.Security.MinFormMs != nil && *req.Security.MinFormMs >= 0 && *req.Security.MinFormMs <= 10000 {
		cfg.Security.MinFormMs = *req.Security.MinFormMs
		securityConfigChanged = true
	}

	if req.Server.SharedCacheMaxSizeMB != nil {
		sizeMB := *req.Server.SharedCacheMaxSizeMB
		if sizeMB < 8 {
			sizeMB = 8
		}
		if sizeMB > 4096 {
			sizeMB = 4096
		}
		cfg.Server.SharedCacheMaxSizeMB = sizeMB
		sharedCacheChanged = true
	}

	if req.Monitoring.MemoryMaxUsagePercent != nil {
		value := *req.Monitoring.MemoryMaxUsagePercent
		if value < 5 {
			value = 5
		}
		if value > 90 {
			value = 90
		}
		cfg.Monitoring.MemoryMaxUsagePercent = value
		memoryOptionsChanged = true
	}

	if req.Monitoring.MemoryReleaseCooldownSec != nil {
		cooldown := *req.Monitoring.MemoryReleaseCooldownSec
		if cooldown < 60 {
			cooldown = 60
		}
		cfg.Monitoring.MemoryReleaseCooldownSec = cooldown
		memoryOptionsChanged = true
	}

	// 保存配置
	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to save configuration")
		return
	}

	if sharedCacheChanged {
		s.updateSharedCache(s.config.Server.SharedCacheMaxSizeMB)
	}
	if memoryOptionsChanged {
		s.updateMemoryMonitor(s.config.Monitoring.MemoryMaxUsagePercent, s.config.Monitoring.MemoryReleaseCooldownSec)
	}
	if sslConfigChanged {
		s.syncSSLManagerConfig()
	}
	if proxyConfigChanged {
		s.syncProxyManagerConfig()
	}
	if securityConfigChanged {
		s.syncSecurityManagerConfig()
	}

	// 如果管理前缀变化，重建路由并发送通知
	if oldPrefix != s.config.AdminPrefix {
		s.mux = http.NewServeMux()
		s.setupRoutes()

		// 发送前缀变更通知
		s.sendAdminPrefixChangeNotification(oldPrefix, s.config.AdminPrefix)
	}

	s.writeSuccessResponse(w, map[string]interface{}{
		"admin_prefix": s.config.AdminPrefix,
		"updated_at":   time.Now().Format("2006-01-02 15:04:05"),
	}, "Settings updated successfully")
}

// handleAPISettingsBasic 处理前端基础设置保存
func (s *Server) handleAPISettingsBasic(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	if !s.authorizeAPI(w, r, false) { // 需要写权限
		return
	}

	if r.Method != "POST" {
		s.writeErrorResponse(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		AdminPrefix              string   `json:"adminPrefix,omitempty"`
		HTTPPort                 string   `json:"httpPort,omitempty"`
		HTTPSPort                string   `json:"httpsPort,omitempty"`
		AutoSSL                  *bool    `json:"autoSSL,omitempty"`
		LetsEncryptEmail         string   `json:"letsEncryptEmail,omitempty"`
		SSLProvider              string   `json:"sslProvider,omitempty"`
		SSLStaging               *bool    `json:"sslStaging,omitempty"`
		EnableDDoSProtection     *bool    `json:"enableDDoSProtection,omitempty"`
		MaxRequestsPerMinute     string   `json:"maxRequestsPerMinute,omitempty"`
		EnableRateLimit          *bool    `json:"enableRateLimit,omitempty"`
		EnableHTTPS              *bool    `json:"enableHttps,omitempty"`
		HTTP2Enabled             *bool    `json:"http2Enabled,omitempty"`
		HTTP3Enabled             *bool    `json:"http3Enabled,omitempty"`
		EnableAccessLog          *bool    `json:"enableAccessLog,omitempty"`
		AccessLogPath            *string  `json:"accessLogPath,omitempty"`
		AccessLogFormat          *string  `json:"accessLogFormat,omitempty"`
		EnableErrorLog           *bool    `json:"enableErrorLog,omitempty"`
		LogLevel                 string   `json:"logLevel,omitempty"`
		SharedCacheMaxSizeMB     *int     `json:"sharedCacheMaxSizeMB,omitempty"`
		MemoryMaxUsagePercent    *float64 `json:"memoryMaxUsagePercent,omitempty"`
		MemoryReleaseCooldownSec *int     `json:"memoryReleaseCooldownSec,omitempty"`
		ResponseHeaderTimeoutSec *int     `json:"responseHeaderTimeoutSec,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("Invalid JSON format: %s", err.Error()))
		return
	}

	// 记录旧前缀用于路由重建
	oldPrefix := cfg.AdminPrefix
	sharedCacheChanged := false
	memoryOptionsChanged := false
	sslConfigChanged := false
	proxyConfigChanged := false
	securityConfigChanged := false

	// 更新配置（只更新提供的字段）
	if req.AdminPrefix != "" && req.AdminPrefix != oldPrefix {
		cfg.AdminPrefix = req.AdminPrefix
	}

	if req.HTTPSPort != "" {
		if port, err := strconv.Atoi(req.HTTPSPort); err == nil && port > 0 && port <= 65535 {
			cfg.Server.Port = port
		}
	}

	if req.LetsEncryptEmail != "" {
		cfg.SSL.Email = req.LetsEncryptEmail
		sslConfigChanged = true
	}

	if req.SSLStaging != nil {
		cfg.SSL.Staging = *req.SSLStaging
		sslConfigChanged = true
	}

	if req.EnableHTTPS != nil {
		cfg.Server.EnableHTTPS = *req.EnableHTTPS
	}

	if req.HTTP2Enabled != nil {
		cfg.Server.HTTP2Enabled = *req.HTTP2Enabled
	}

	if req.HTTP3Enabled != nil {
		cfg.Server.HTTP3Enabled = *req.HTTP3Enabled
	}

	if req.EnableDDoSProtection != nil {
		cfg.Security.EnableDDOS = *req.EnableDDoSProtection
		securityConfigChanged = true
	}

	if req.MaxRequestsPerMinute != "" {
		if maxReq, err := strconv.Atoi(req.MaxRequestsPerMinute); err == nil && maxReq > 0 {
			cfg.Security.MaxAttempts5Min = maxReq
			// 同步更新 DDoS 防护器的阈值
			if s.ddosProtector != nil {
				s.ddosProtector.SetCustomRequestsPer5Minutes(maxReq)
			}
			securityConfigChanged = true
		}
	}

	if req.EnableRateLimit != nil {
		cfg.Security.EnableUAFilter = *req.EnableRateLimit
		securityConfigChanged = true
	}

	if req.EnableAccessLog != nil {
		cfg.Server.AccessLogEnabled = *req.EnableAccessLog
	}

	if req.AccessLogPath != nil {
		cfg.Server.AccessLogPath = *req.AccessLogPath
	}
	if req.AccessLogFormat != nil && *req.AccessLogFormat != "" {
		format := strings.ToLower(*req.AccessLogFormat)
		if format == "nginx" || format == "apache" || format == "json" {
			cfg.Server.AccessLogFormat = format
		}
	}

	if req.LogLevel != "" {
		cfg.Server.LogLevel = req.LogLevel
	}

	if req.SharedCacheMaxSizeMB != nil {
		sizeMB := *req.SharedCacheMaxSizeMB
		if sizeMB < 8 {
			sizeMB = 8
		}
		if sizeMB > 4096 {
			sizeMB = 4096
		}
		cfg.Server.SharedCacheMaxSizeMB = sizeMB
		sharedCacheChanged = true
	}

	if req.MemoryMaxUsagePercent != nil {
		value := *req.MemoryMaxUsagePercent
		if value < 5 {
			value = 5
		}
		if value > 90 {
			value = 90
		}
		cfg.Monitoring.MemoryMaxUsagePercent = value
		memoryOptionsChanged = true
	}

	if req.MemoryReleaseCooldownSec != nil {
		cooldown := *req.MemoryReleaseCooldownSec
		if cooldown < 60 {
			cooldown = 60
		}
		cfg.Monitoring.MemoryReleaseCooldownSec = cooldown
		memoryOptionsChanged = true
	}

	if req.ResponseHeaderTimeoutSec != nil {
		sec := *req.ResponseHeaderTimeoutSec
		if sec < 1 {
			sec = 1
		}
		if sec > 120 {
			sec = 120
		}
		cfg.Proxy.DefaultResponseHeaderTimeoutSec = sec
		proxyConfigChanged = true
	}

	if memoryOptionsChanged {
		s.updateMemoryMonitor(cfg.Monitoring.MemoryMaxUsagePercent, cfg.Monitoring.MemoryReleaseCooldownSec)
	}

	// 保存配置
	if err := s.updateConfig(func(current *config.Config) error { *current = *cfg; return nil }); err != nil {
		s.log.Errorf("保存配置失败: %v", err)
		s.writeErrorResponse(w, http.StatusInternalServerError, fmt.Sprintf("Failed to save configuration: %s", err.Error()))
		return
	}

	if sharedCacheChanged {
		s.updateSharedCache(s.config.Server.SharedCacheMaxSizeMB)
	}
	if memoryOptionsChanged {
		s.updateMemoryMonitor(s.config.Monitoring.MemoryMaxUsagePercent, s.config.Monitoring.MemoryReleaseCooldownSec)
	}
	if sslConfigChanged {
		s.syncSSLManagerConfig()
	}
	if proxyConfigChanged {
		s.syncProxyManagerConfig()
	}
	if securityConfigChanged {
		s.syncSecurityManagerConfig()
	}

	// 如果管理前缀变化，重建路由并发送通知
	if oldPrefix != s.config.AdminPrefix {
		s.mux = http.NewServeMux()
		s.setupRoutes()
		s.log.Infof("管理前缀已从 %s 更改为 %s，路由已重建", oldPrefix, s.config.AdminPrefix)

		// 发送前缀变更通知
		s.sendAdminPrefixChangeNotification(oldPrefix, s.config.AdminPrefix)
	}

	s.writeSuccessResponse(w, map[string]interface{}{
		"adminPrefix": s.config.AdminPrefix,
		"httpsPort":   s.config.Server.Port,
		"updated_at":  time.Now().Format("2006-01-02 15:04:05"),
	}, "基础设置保存成功")
}
