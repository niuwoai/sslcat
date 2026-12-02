package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"os"
	"strings"

	"github.com/pquerna/otp/totp"
)

// handleTOTPSetup 处理 TOTP 设置页面
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method == "GET" {
		// 如果已启用 TOTP，显示禁用选项
		if s.currentConfig().Admin.EnableTOTP {
			fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>TOTP设置</title>
			<link href="https://cdnproxy.some.im/cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet"></head><body>
			<div class="container mt-4">
				<h3>TOTP 二次验证已启用</h3>
				<div class="alert alert-success">您的账户已启用 TOTP 二次验证</div>
				<form method="POST">
					<input type="hidden" name="action" value="disable">
					<button class="btn btn-warning" type="submit">禁用 TOTP</button>
					<a class="btn btn-secondary ms-2" href="%s/settings">返回</a>
				</form>
			</div></body></html>`, s.currentConfig().AdminPrefix)
			return
		}

		// 生成新的 TOTP 密钥
		key, err := totp.Generate(totp.GenerateOpts{
			Issuer:      "SSLcat",
			AccountName: s.currentConfig().Admin.Username,
		})
		if err != nil {
			http.Error(w, "Failed to generate TOTP key", http.StatusInternalServerError)
			return
		}

		// 生成二维码
		img, err := key.Image(200, 200)
		if err != nil {
			http.Error(w, "Failed to generate QR code", http.StatusInternalServerError)
			return
		}

		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			http.Error(w, "Failed to encode QR code", http.StatusInternalServerError)
			return
		}

		qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())

		fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>TOTP设置</title>
		<link href="https://cdnproxy.some.im/cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet"></head><body>
		<div class="container mt-4">
			<h3>设置 TOTP 二次验证</h3>
			<div class="row">
				<div class="col-md-6">
					<h5>1. 扫描二维码</h5>
					<img src="%s" alt="TOTP QR Code" class="img-fluid mb-3">
					<p class="text-muted">使用 Google Authenticator、Authy 等应用扫描上方二维码</p>
				</div>
				<div class="col-md-6">
					<h5>2. 输入验证码</h5>
					<form method="POST">
						<input type="hidden" name="secret" value="%s">
						<input type="hidden" name="action" value="enable">
						<div class="mb-3">
							<label class="form-label">6位验证码</label>
							<input class="form-control" name="code" placeholder="123456" required maxlength="6" pattern="[0-9]{6}">
						</div>
						<button class="btn btn-primary" type="submit">启用 TOTP</button>
						<a class="btn btn-secondary ms-2" href="%s/settings">取消</a>
					</form>
				</div>
			</div>
		</div></body></html>`, qrDataURL, key.Secret(), s.currentConfig().AdminPrefix)
		return
	}

	if r.Method == "POST" {
		action := r.FormValue("action")

		if action == "disable" {
			// 禁用 TOTP：先在候选配置上编辑并保存，成功后才删除密钥文件并发布
			s.configEditMu.Lock()
			defer s.configEditMu.Unlock()

			candidate, err := cloneConfigForMutate(s.config)
			if err != nil {
				s.log.Errorf("克隆 TOTP 配置失败: %v", err)
				http.Error(w, "Failed to load configuration", http.StatusInternalServerError)
				return
			}

			candidate.Admin.EnableTOTP = false
			candidate.Admin.TOTPSecret = ""

			if err := candidate.Save(candidate.ConfigFile); err != nil {
				s.log.Errorf("保存 TOTP 禁用配置失败: %v", err)
				http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
				return
			}

			// 删除TOTP密钥文件：保存已成功，删除失败仅记录，不影响禁用结果
			if candidate.Admin.TOTPSecretFile != "" {
				if err := os.Remove(candidate.Admin.TOTPSecretFile); err != nil && !os.IsNotExist(err) {
					s.log.Warnf("删除 TOTP 密钥文件失败: %v", err)
				}
			}

			s.publishSensitiveConfigLocked(candidate)
			http.Redirect(w, r, candidate.AdminPrefix+"/settings", http.StatusFound)
			return
		}

		if action == "enable" {
			// 启用 TOTP
			secret := r.FormValue("secret")
			code := r.FormValue("code")

			if secret == "" || code == "" {
				http.Error(w, "Missing secret or code", http.StatusBadRequest)
				return
			}

			// 验证代码
			if !totp.Validate(code, secret) {
				http.Error(w, "Invalid TOTP code", http.StatusBadRequest)
				return
			}

			// 验证通过后在锁内编辑候选配置：保存成功前不写密钥文件、不改共享配置，
			// 保证失败时 TOTP 不会提前生效，也不会留下可用密钥。
			s.configEditMu.Lock()
			defer s.configEditMu.Unlock()

			candidate, err := cloneConfigForMutate(s.config)
			if err != nil {
				s.log.Errorf("克隆 TOTP 配置失败: %v", err)
				http.Error(w, "Failed to load configuration", http.StatusInternalServerError)
				return
			}
			prevEnabled := candidate.Admin.EnableTOTP
			prevSecret := candidate.Admin.TOTPSecret

			candidate.Admin.EnableTOTP = true
			candidate.Admin.TOTPSecret = secret

			// 先保存候选配置；失败则配置与密钥文件都保持原样
			if err := candidate.Save(candidate.ConfigFile); err != nil {
				s.log.Errorf("保存 TOTP 配置失败: %v", err)
				http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
				return
			}

			// 保存TOTP密钥到文件；失败则回滚已保存的启用状态，避免启用后无可用密钥
			if secretFile := candidate.Admin.TOTPSecretFile; secretFile != "" {
				if err := writeSensitiveFileAtomically(secretFile, []byte(secret+"\n"), 0600); err != nil {
					candidate.Admin.EnableTOTP = prevEnabled
					candidate.Admin.TOTPSecret = prevSecret
					if rollbackErr := candidate.Save(candidate.ConfigFile); rollbackErr != nil {
						s.log.Errorf("回滚 TOTP 配置失败: %v", rollbackErr)
					}
					s.log.Errorf("保存 TOTP 密钥文件失败: %v", err)
					http.Error(w, "Failed to save TOTP secret: "+err.Error(), http.StatusInternalServerError)
					return
				}
			}

			s.publishSensitiveConfigLocked(candidate)

			http.Redirect(w, r, candidate.AdminPrefix+"/settings", http.StatusFound)
			return
		}
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// verifyTOTP 验证 TOTP 代码
func (s *Server) verifyTOTP(code string) bool {
	if !s.currentConfig().Admin.EnableTOTP {
		return true // TOTP 未启用时直接通过
	}

	// 获取有效的TOTP密钥
	secret := s.getEffectiveTOTPSecret()
	if secret == "" {
		return true // 无密钥时直接通过
	}

	return totp.Validate(code, secret)
}

// getEffectiveTOTPSecret 获取有效的TOTP密钥：优先从文件读取
func (s *Server) getEffectiveTOTPSecret() string {
	secretFile := s.currentConfig().Admin.TOTPSecretFile
	if secretFile != "" {
		if b, err := os.ReadFile(secretFile); err == nil {
			secret := strings.TrimSpace(string(b))
			if secret != "" {
				return secret
			}
		}
	}
	return s.currentConfig().Admin.TOTPSecret
}

// handleAPITOTPStatus 获取 TOTP 状态
func (s *Server) handleAPITOTPStatus(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"success": true,
		"enabled": s.currentConfig().Admin.EnableTOTP,
	}
	_ = json.NewEncoder(w).Encode(response)
}

// handleAPITOTPGenerate 生成新的 TOTP 密钥和二维码
func (s *Server) handleAPITOTPGenerate(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 生成新的 TOTP 密钥
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "SSLcat",
		AccountName: s.currentConfig().Admin.Username,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to generate TOTP key",
		})
		return
	}

	// 生成二维码
	img, err := key.Image(200, 200)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to generate QR code",
		})
		return
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to encode QR code",
		})
		return
	}

	qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"secret":  key.Secret(),
		"qr_code": qrDataURL,
		"issuer":  "SSLcat",
		"account": s.currentConfig().Admin.Username,
	})
}

// handleAPITOTPEnable 启用 TOTP
func (s *Server) handleAPITOTPEnable(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid JSON",
		})
		return
	}

	if req.Secret == "" || req.Code == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Missing secret or code",
		})
		return
	}

	// 验证代码
	if !totp.Validate(req.Code, req.Secret) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid TOTP code",
		})
		return
	}

	// 在锁内编辑候选配置：保存成功前不写密钥文件、不改共享配置
	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Errorf("克隆 TOTP 配置失败: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to load configuration",
		})
		return
	}
	prevEnabled := candidate.Admin.EnableTOTP
	prevSecret := candidate.Admin.TOTPSecret

	candidate.Admin.EnableTOTP = true
	candidate.Admin.TOTPSecret = req.Secret

	// 先保存候选配置；失败则配置与密钥文件都保持原样，TOTP 不会提前生效
	if err := candidate.Save(candidate.ConfigFile); err != nil {
		s.log.Errorf("保存 TOTP 配置失败: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to save configuration",
		})
		return
	}

	// 保存TOTP密钥到文件；失败则回滚已保存的启用状态，避免启用后无可用密钥
	if secretFile := candidate.Admin.TOTPSecretFile; secretFile != "" {
		if err := writeSensitiveFileAtomically(secretFile, []byte(req.Secret+"\n"), 0600); err != nil {
			candidate.Admin.EnableTOTP = prevEnabled
			candidate.Admin.TOTPSecret = prevSecret
			if rollbackErr := candidate.Save(candidate.ConfigFile); rollbackErr != nil {
				s.log.Errorf("回滚 TOTP 配置失败: %v", rollbackErr)
			}
			s.log.Errorf("保存 TOTP 密钥文件失败: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "Failed to save TOTP secret: " + err.Error(),
			})
			return
		}
	}

	s.publishSensitiveConfigLocked(candidate)

	// 审计日志
	clientIP := s.getClientIP(r)
	s.audit("totp_enabled", clientIP)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "TOTP enabled successfully",
	})
}

// handleAPITOTPDisable 禁用 TOTP
func (s *Server) handleAPITOTPDisable(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 禁用 TOTP：先在候选配置上编辑并保存，成功后才删除密钥文件并发布
	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()

	candidate, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Errorf("克隆 TOTP 配置失败: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to load configuration",
		})
		return
	}

	candidate.Admin.EnableTOTP = false
	candidate.Admin.TOTPSecret = ""

	if err := candidate.Save(candidate.ConfigFile); err != nil {
		s.log.Errorf("保存 TOTP 禁用配置失败: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Failed to save configuration",
		})
		return
	}

	// 删除TOTP密钥文件：保存已成功，删除失败仅记录，不影响禁用结果
	if candidate.Admin.TOTPSecretFile != "" {
		if err := os.Remove(candidate.Admin.TOTPSecretFile); err != nil && !os.IsNotExist(err) {
			s.log.Warnf("删除 TOTP 密钥文件失败: %v", err)
		}
	}

	s.publishSensitiveConfigLocked(candidate)

	// 审计日志
	clientIP := s.getClientIP(r)
	s.audit("totp_disabled", clientIP)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "TOTP disabled successfully",
	})
}
