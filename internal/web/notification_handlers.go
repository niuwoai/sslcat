package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/xurenlu/sslcat/internal/notification"
)

// handleNotifications 通知管理页面
func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	// 检查权限
	currentUser := s.getCurrentUser(r)
	if currentUser == nil || (currentUser.Role != RoleSuperAdmin && currentUser.Role != RoleAdmin) {
		http.Error(w, "权限不足", http.StatusForbidden)
		return
	}

	// 已迁移到 React SPA
	s.handleSPA(w, r)
}

// handleNotificationTest 测试通知
func (s *Server) handleNotificationTest(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	// 检查权限
	currentUser := s.getCurrentUser(r)
	if currentUser == nil || currentUser.Role != RoleSuperAdmin {
		http.Error(w, "权限不足", http.StatusForbidden)
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 支持两种格式：JSON 和 FormData
	var notificationType, level, title, message string

	// 尝试解析JSON
	contentType := r.Header.Get("Content-Type")
	if contentType == "application/json" {
		var testData struct {
			Type    string `json:"type"`
			Level   string `json:"level"`
			Title   string `json:"title"`
			Message string `json:"message"`
		}

		if err := json.NewDecoder(r.Body).Decode(&testData); err != nil {
			http.Error(w, "无效的JSON数据", http.StatusBadRequest)
			return
		}

		notificationType = testData.Type
		level = testData.Level
		title = testData.Title
		message = testData.Message
	} else {
		// 兼容表单数据
		notificationType = r.FormValue("type")
		level = r.FormValue("level")
		title = r.FormValue("title")
		message = r.FormValue("message")
	}

	if notificationType == "" || level == "" || title == "" || message == "" {
		http.Error(w, "参数不完整", http.StatusBadRequest)
		return
	}

	// 创建测试通知
	notification := &notification.Notification{
		Type:    notification.NotificationType(notificationType),
		Level:   notification.NotificationLevel(parseLevel(level)),
		Title:   title,
		Message: message,
		Details: map[string]any{
			"test":      true,
			"tested_by": currentUser.Username,
			"tested_at": time.Now().Format(time.RFC3339),
		},
	}

	err := s.notificationIntegrator.GetManager().Send(notification)
	if err != nil {
		http.Error(w, fmt.Sprintf("发送测试通知失败: %v", err), http.StatusInternalServerError)
		return
	}

	// 返回成功响应
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "测试通知已发送",
	})
}

// handleNotificationStats 获取通知统计API
func (s *Server) handleNotificationStats(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	stats := s.notificationIntegrator.GetNotificationStats()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

// handleNotificationHistory 获取通知历史API
func (s *Server) handleNotificationHistory(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	limit := 50
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 200 {
			limit = l
		}
	}

	history := s.notificationIntegrator.GetNotificationHistory(limit)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(history)
}

// handleNotificationTestChannels 测试通知渠道
func (s *Server) handleNotificationTestChannels(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	// 检查权限
	currentUser := s.getCurrentUser(r)
	if currentUser == nil || currentUser.Role != RoleSuperAdmin {
		http.Error(w, "权限不足", http.StatusForbidden)
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 测试所有通知渠道
	results := s.notificationIntegrator.GetManager().TestNotificationChannels()

	// 返回测试结果
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"results": results,
	})
}

// handleNotificationConfig 获取通知配置
func (s *Server) handleNotificationConfig(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeAPI(w, r, false) { // 需要写权限
		return
	}

	if r.Method == "GET" {
		// 返回当前通知配置
		config := s.currentConfig().Notification

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"config":  config,
		})
	} else if r.Method == "POST" {
		// 更新通知配置
		var updateConfig struct {
			MinNotificationLevel string                            `json:"min_notification_level"`
			Channels             map[string]map[string]interface{} `json:"channels"`
		}

		if err := json.NewDecoder(r.Body).Decode(&updateConfig); err != nil {
			http.Error(w, "无效的JSON数据", http.StatusBadRequest)
			return
		}

		// 整个编辑事务在锁内完成：克隆当前配置为候选，只改副本，
		// 保存成功后才发布，失败时共享配置与通知管理器保持原状。
		s.configEditMu.Lock()
		defer s.configEditMu.Unlock()

		candidate, err := cloneConfigForMutate(s.config)
		if err != nil {
			s.log.Errorf("克隆通知配置失败: %v", err)
			http.Error(w, "读取配置失败", http.StatusInternalServerError)
			return
		}
		notificationConfig := &candidate.Notification

		// 更新最小通知级别
		if updateConfig.MinNotificationLevel != "" {
			notificationConfig.MinNotificationLevel = updateConfig.MinNotificationLevel
		}

		// 更新邮件配置
		if emailConfig, exists := updateConfig.Channels["email"]; exists {
			if enabled, ok := emailConfig["enabled"].(bool); ok {
				notificationConfig.Channels.Email.Enabled = enabled
			}
			// 邮件发送方式
			if method, ok := emailConfig["method"].(string); ok {
				notificationConfig.Channels.Email.Method = method
			}
			// SMTP 配置
			if host, ok := emailConfig["smtp_host"].(string); ok {
				notificationConfig.Channels.Email.SMTPHost = host
			}
			if port, ok := emailConfig["smtp_port"].(float64); ok {
				notificationConfig.Channels.Email.SMTPPort = int(port)
			}
			if username, ok := emailConfig["username"].(string); ok {
				notificationConfig.Channels.Email.Username = username
			}
			if password, ok := emailConfig["password"].(string); ok {
				notificationConfig.Channels.Email.Password = password
			}
			if from, ok := emailConfig["from"].(string); ok {
				notificationConfig.Channels.Email.From = from
			}
			if to, ok := emailConfig["to"].([]interface{}); ok {
				var toList []string
				for _, t := range to {
					if str, ok := t.(string); ok {
						toList = append(toList, str)
					}
				}
				notificationConfig.Channels.Email.To = toList
			}
			if useTLS, ok := emailConfig["use_tls"].(bool); ok {
				notificationConfig.Channels.Email.UseTLS = useTLS
			}
			// Sendmail 配置
			if sendmailCommand, ok := emailConfig["sendmail_command"].(string); ok {
				notificationConfig.Channels.Email.SendmailCommand = sendmailCommand
			}
			if sendmailArgs, ok := emailConfig["sendmail_args"].(string); ok {
				notificationConfig.Channels.Email.SendmailArgs = sendmailArgs
			}
			// Resend 配置
			if resendAPIKey, ok := emailConfig["resend_api_key"].(string); ok {
				notificationConfig.Channels.Email.ResendAPIKey = resendAPIKey
			}
			if resendFrom, ok := emailConfig["resend_from"].(string); ok {
				notificationConfig.Channels.Email.ResendFrom = resendFrom
			}
			if resendTo, ok := emailConfig["resend_to"].(string); ok {
				notificationConfig.Channels.Email.ResendTo = resendTo
			}
			// Mailgun 配置
			if mailgunAPIKey, ok := emailConfig["mailgun_api_key"].(string); ok {
				notificationConfig.Channels.Email.MailgunAPIKey = mailgunAPIKey
			}
			if mailgunDomain, ok := emailConfig["mailgun_domain"].(string); ok {
				notificationConfig.Channels.Email.MailgunDomain = mailgunDomain
			}
			if mailgunFrom, ok := emailConfig["mailgun_from"].(string); ok {
				notificationConfig.Channels.Email.MailgunFrom = mailgunFrom
			}
			if mailgunTo, ok := emailConfig["mailgun_to"].(string); ok {
				notificationConfig.Channels.Email.MailgunTo = mailgunTo
			}
			// SendGrid 配置
			if sendgridAPIKey, ok := emailConfig["sendgrid_api_key"].(string); ok {
				notificationConfig.Channels.Email.SendGridAPIKey = sendgridAPIKey
			}
			if sendgridFrom, ok := emailConfig["sendgrid_from"].(string); ok {
				notificationConfig.Channels.Email.SendGridFrom = sendgridFrom
			}
			if sendgridTo, ok := emailConfig["sendgrid_to"].(string); ok {
				notificationConfig.Channels.Email.SendGridTo = sendgridTo
			}
		}

		// 更新Webhook配置（包括Slack、企业微信、飞书等）
		if webhookConfig, exists := updateConfig.Channels["webhook"]; exists {
			if enabled, ok := webhookConfig["enabled"].(bool); ok {
				notificationConfig.Channels.Webhook.Enabled = enabled
			}
			// 支持多个URL
			if urls, ok := webhookConfig["urls"].([]interface{}); ok {
				var urlList []string
				for _, u := range urls {
					if str, ok := u.(string); ok && str != "" {
						urlList = append(urlList, str)
					}
				}
				notificationConfig.Channels.Webhook.URLs = urlList
				// 为了向后兼容，也设置单个URL（使用第一个）
				if len(urlList) > 0 {
					notificationConfig.Channels.Webhook.URL = urlList[0]
				}
			}
			// 向后兼容单个URL
			if url, ok := webhookConfig["url"].(string); ok && url != "" {
				notificationConfig.Channels.Webhook.URL = url
				// 如果没有URLs数组，则创建一个
				if len(notificationConfig.Channels.Webhook.URLs) == 0 {
					notificationConfig.Channels.Webhook.URLs = []string{url}
				}
			}
			if headers, ok := webhookConfig["headers"].(map[string]interface{}); ok {
				headerMap := make(map[string]string)
				for k, v := range headers {
					if str, ok := v.(string); ok {
						headerMap[k] = str
					}
				}
				notificationConfig.Channels.Webhook.Headers = headerMap
			}
			if timeout, ok := webhookConfig["timeout"].(float64); ok {
				notificationConfig.Channels.Webhook.Timeout = int(timeout)
			}
		}

		// 如果环境变量存在，清空配置文件中的敏感字段，避免泄露
		if os.Getenv("RESEND_API_KEY") != "" {
			notificationConfig.Channels.Email.ResendAPIKey = ""
		}
		if os.Getenv("MAILGUN_API_KEY") != "" {
			notificationConfig.Channels.Email.MailgunAPIKey = ""
		}
		if os.Getenv("SENDGRID_API_KEY") != "" {
			notificationConfig.Channels.Email.SendGridAPIKey = ""
		}
		if os.Getenv("NOTIFICATION_SMTP_PASSWORD") != "" {
			notificationConfig.Channels.Email.Password = ""
		}

		// 保存配置候选到文件；失败则不发布，通知管理器继续使用旧配置
		if err := candidate.Save(candidate.ConfigFile); err != nil {
			http.Error(w, fmt.Sprintf("保存配置失败: %v", err), http.StatusInternalServerError)
			return
		}

		// 保存成功后发布候选配置，并让通知管理器立即使用新配置
		s.publishSensitiveConfigLocked(candidate)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "通知配置已更新",
		})
	} else {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// parseLevel 解析通知级别
func parseLevel(level string) int {
	switch level {
	case "info":
		return 0
	case "warning":
		return 1
	case "error":
		return 2
	case "critical":
		return 3
	default:
		return 0
	}
}
