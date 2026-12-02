package web

import (
	"encoding/json"
	"net/http"

	"github.com/xurenlu/sslcat/internal/imageopt"
)

// handleAPIImageOptConfig 处理图片优化配置API
func (s *Server) handleAPIImageOptConfig(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	switch r.Method {
	case "GET":
		s.handleGetImageOptConfig(w, r)
	case "POST":
		s.handleUpdateImageOptConfig(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleGetImageOptConfig 获取图片优化配置
func (s *Server) handleGetImageOptConfig(w http.ResponseWriter, r *http.Request) {
	// 与配置发布互斥：读锁内取快照，避免读到发布过程中的中间状态
	s.configEditMu.Lock()
	imageConfig := s.config.ImageOptimization
	s.configEditMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"config":  imageConfig,
	})
}

// handleUpdateImageOptConfig 更新图片优化配置
func (s *Server) handleUpdateImageOptConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Config imageopt.Config `json:"config"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// 在独立候选配置上编辑，保存成功后才发布到运行配置
	candidate, err := s.lockConfigForMutate()
	if err != nil {
		s.log.Errorf("Failed to clone config: %v", err)
		http.Error(w, "Failed to save config", http.StatusInternalServerError)
		return
	}

	candidate.ImageOptimization.Enabled = req.Config.Enabled
	candidate.ImageOptimization.AutoWebP = req.Config.AutoWebP
	candidate.ImageOptimization.WebPQuality = req.Config.WebPQuality
	candidate.ImageOptimization.JPEGQuality = req.Config.JPEGQuality
	candidate.ImageOptimization.PNGLevel = req.Config.PNGLevel
	candidate.ImageOptimization.StripMetadata = req.Config.StripMetadata
	candidate.ImageOptimization.AllowResize = req.Config.AllowResize
	candidate.ImageOptimization.MaxWidth = req.Config.MaxWidth
	candidate.ImageOptimization.MaxHeight = req.Config.MaxHeight
	candidate.ImageOptimization.AllowedSizes = req.Config.AllowedSizes
	candidate.ImageOptimization.CacheEnabled = req.Config.CacheEnabled
	candidate.ImageOptimization.CacheTTL = req.Config.CacheTTL
	candidate.ImageOptimization.MaxCacheSize = req.Config.MaxCacheSize
	candidate.ImageOptimization.IncludePatterns = req.Config.IncludePatterns
	candidate.ImageOptimization.ExcludePatterns = req.Config.ExcludePatterns

	// 保存配置到文件：失败时不发布候选，也不改动运行中的优化器
	if err := s.saveAndPublishConfigLocked(candidate); err != nil {
		s.log.Errorf("Failed to save config: %v", err)
		http.Error(w, "Failed to save config", http.StatusInternalServerError)
		return
	}

	// 更新优化器配置（仅在保存成功后执行，保持原有运行副作用）
	s.imageOptimizer.UpdateConfig(&req.Config)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "图片优化配置已更新",
	})
}

// handleAPIImageOptStats 获取图片优化统计
func (s *Server) handleAPIImageOptStats(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stats := s.imageOptimizer.GetStats()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"stats":   stats,
	})
}

// handleAPIImageOptCacheClear 清空图片缓存
func (s *Server) handleAPIImageOptCacheClear(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.imageOptimizer.ClearCache()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "图片缓存已清空",
	})
}
