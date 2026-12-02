package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/xurenlu/sslcat/internal/config"
)

// readConfigSnapshot 返回运行配置的只读深拷贝快照。
// GET（页面渲染、远程环境探测）在锁外读取一致配置，避免与候选配置发布交错。
func (s *Server) readConfigSnapshot() *config.Config {
	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()
	snapshot, err := cloneConfigForMutate(s.config)
	if err != nil {
		s.log.Warnf("读取配置快照失败: %v", err)
		return s.config
	}
	return snapshot
}

// currentAdminPrefix 读取管理前缀快照，保持重定向语义的同时避免读到发布中的配置。
func (s *Server) currentAdminPrefix() string {
	s.configEditMu.Lock()
	defer s.configEditMu.Unlock()
	return s.config.AdminPrefix
}

// PHP 站点管理页面
func (s *Server) handlePHPSites(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	// 检测远程环境状态：先取只读配置快照，逐个探测（不在锁内做 I/O）
	cfgSnapshot := s.readConfigSnapshot()
	remoteDetector := NewPHPRemoteDetector(cfgSnapshot)
	siteStatuses := make(map[string]interface{})

	for _, site := range cfgSnapshot.PHPSites {
		status, err := remoteDetector.GetRemoteEnvironmentStatus(site.Domain)
		if err != nil {
			s.log.Errorf("检测远程环境状态失败 %s: %v", site.Domain, err)
			status = map[string]interface{}{
				"domain": site.Domain,
				"error":  err.Error(),
			}
		}
		siteStatuses[site.Domain] = status
	}

	// 已迁移到 React SPA
	s.handleSPA(w, r)
}

func (s *Server) handlePHPSitesAdd(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))
	root := strings.TrimSpace(r.FormValue("root"))
	index := strings.TrimSpace(r.FormValue("index"))
	if index == "" {
		index = "index.php"
	}
	fcgi := strings.TrimSpace(r.FormValue("fcgi_addr"))
	if domain == "" || root == "" || fcgi == "" {
		http.Error(w, "domain/root/fcgi required", http.StatusBadRequest)
		return
	}
	if err := os.MkdirAll(root, 0755); err != nil {
		http.Error(w, fmt.Sprintf("failed to create root: %v", err), http.StatusBadRequest)
		return
	}

	// 在独立候选配置上编辑，保存成功后才发布到运行配置
	candidate, err := s.lockConfigForMutate()
	if err != nil {
		s.log.Errorf("failed to clone config: %v", err)
		http.Redirect(w, r, s.currentAdminPrefix()+"/php-sites", http.StatusFound)
		return
	}

	updated := false
	for i := range candidate.PHPSites {
		if strings.EqualFold(candidate.PHPSites[i].Domain, domain) {
			candidate.PHPSites[i].Root = root
			candidate.PHPSites[i].Index = index
			candidate.PHPSites[i].FCGIAddr = fcgi
			candidate.PHPSites[i].Enabled = true
			updated = true
			break
		}
	}
	if !updated {
		candidate.PHPSites = append(candidate.PHPSites, config.PHPSite{Domain: domain, Root: root, Index: index, Enabled: true, FCGIAddr: fcgi})
	}

	if err := s.saveAndPublishConfigLocked(candidate); err != nil {
		s.log.Errorf("failed to save config: %v", err)
		http.Redirect(w, r, s.currentAdminPrefix()+"/php-sites", http.StatusFound)
		return
	}

	// 异步允许域名触发证书申请（若启用 ACME），避免阻塞 HTTP 响应
	if s.sslManager != nil {
		go func(d string) {
			_ = s.sslManager.EnsureDomainCert(d)
		}(domain)
	}
	http.Redirect(w, r, s.currentAdminPrefix()+"/php-sites", http.StatusFound)
}

func (s *Server) handlePHPSitesDelete(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))

	// 在独立候选配置上编辑，保存成功后才发布到运行配置
	candidate, err := s.lockConfigForMutate()
	if err != nil {
		s.log.Errorf("failed to clone config: %v", err)
		http.Redirect(w, r, s.currentAdminPrefix()+"/php-sites", http.StatusFound)
		return
	}

	var out []config.PHPSite
	for _, ss := range candidate.PHPSites {
		if !strings.EqualFold(ss.Domain, domain) {
			out = append(out, ss)
		}
	}
	candidate.PHPSites = out

	// 与原行为一致：页面始终重定向，保存失败只记录日志且不发布候选
	if err := s.saveAndPublishConfigLocked(candidate); err != nil {
		s.log.Errorf("failed to save config: %v", err)
	}
	http.Redirect(w, r, s.currentAdminPrefix()+"/php-sites", http.StatusFound)
}

// 在代理前尝试处理 PHP
func (s *Server) tryServePHP(w http.ResponseWriter, r *http.Request) bool {
	// 先尝试 PHP；若未命中返回 false
	return s.servePHP(w, r)
}

// 获取 PHP 远程环境状态 API
func (s *Server) handlePHPRemoteStatus(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain parameter required", http.StatusBadRequest)
		return
	}

	remoteDetector := NewPHPRemoteDetector(s.readConfigSnapshot())
	status, err := remoteDetector.GetRemoteEnvironmentStatus(domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// 获取远程环境设置指南
func (s *Server) handlePHPRemoteGuide(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain parameter required", http.StatusBadRequest)
		return
	}

	remoteDetector := NewPHPRemoteDetector(s.readConfigSnapshot())
	guide, err := remoteDetector.GenerateRemoteSetupGuide(domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(guide))
}

// 检查远程环境能力
func (s *Server) handlePHPRemoteCapabilities(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	domain := r.URL.Query().Get("domain")
	if domain == "" {
		http.Error(w, "domain parameter required", http.StatusBadRequest)
		return
	}

	remoteDetector := NewPHPRemoteDetector(s.readConfigSnapshot())
	capabilities, err := remoteDetector.CheckRemoteCapabilities(domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(capabilities)
}
