package web

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/xurenlu/sslcat/internal/config"
)

func newConfigTxnServer(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	return &Server{config: cfg, log: logrus.NewEntry(logrus.New())}
}

func TestConfigSnapshotIsDetached(t *testing.T) {
	cfg := config.GetDefaultConfigForTest()
	cfg.SSL.Domains = []string{"a.example"}
	s := newConfigTxnServer(t, cfg)

	snapshot := s.configSnapshot()
	snapshot.SSL.Domains[0] = "changed.example"
	snapshot.AdminPrefix = "/other"

	if cfg.SSL.Domains[0] != "a.example" {
		t.Errorf("快照与运行配置共享了切片: %#v", cfg.SSL.Domains)
	}
	if cfg.AdminPrefix == "/other" {
		t.Errorf("快照修改写穿到了运行配置")
	}
}

func TestUpdateConfigCommitsEdit(t *testing.T) {
	dir := t.TempDir()
	cfg := config.GetDefaultConfigForTest()
	cfg.ConfigFile = filepath.Join(dir, "sslcat.conf")
	cfg.AdminPrefix = "/sslcat-admin"
	if err := cfg.Save(cfg.ConfigFile); err != nil {
		t.Fatalf("保存初始配置失败: %v", err)
	}
	s := newConfigTxnServer(t, cfg)

	err := s.updateConfig(func(candidate *config.Config) error {
		candidate.AdminPrefix = "/panel"
		candidate.SSL.Domains = append(candidate.SSL.Domains, "new.example")
		return nil
	})
	if err != nil {
		t.Fatalf("事务提交失败: %v", err)
	}

	if s.config.AdminPrefix != "/panel" {
		t.Errorf("运行配置未更新，前缀仍是 %q", s.config.AdminPrefix)
	}
	if got := len(s.config.SSL.Domains); got == 0 || s.config.SSL.Domains[got-1] != "new.example" {
		t.Errorf("运行配置未包含新增域名: %#v", s.config.SSL.Domains)
	}

	// 生效的配置必须是另一份对象，且不与编辑前的配置共享切片。
	if s.config == cfg {
		t.Errorf("事务直接改了原配置对象")
	}

	reloaded, err := config.Load(cfg.ConfigFile)
	if err != nil {
		t.Fatalf("回读已保存配置失败: %v", err)
	}
	if reloaded.AdminPrefix != "/panel" {
		t.Errorf("磁盘上的配置未更新，前缀是 %q", reloaded.AdminPrefix)
	}
}

func TestUpdateConfigKeepsConfigWhenEditFails(t *testing.T) {
	dir := t.TempDir()
	cfg := config.GetDefaultConfigForTest()
	cfg.ConfigFile = filepath.Join(dir, "sslcat.conf")
	cfg.AdminPrefix = "/original"
	if err := cfg.Save(cfg.ConfigFile); err != nil {
		t.Fatalf("保存初始配置失败: %v", err)
	}
	before, err := os.ReadFile(cfg.ConfigFile)
	if err != nil {
		t.Fatalf("读取初始配置失败: %v", err)
	}
	s := newConfigTxnServer(t, cfg)

	err = s.updateConfig(func(candidate *config.Config) error {
		candidate.AdminPrefix = "/changed"
		return os.ErrInvalid
	})
	if err == nil {
		t.Fatal("闭包返回错误时事务应当失败")
	}

	if s.config.AdminPrefix != "/original" {
		t.Errorf("失败的事务修改了运行配置: %q", s.config.AdminPrefix)
	}
	after, err := os.ReadFile(cfg.ConfigFile)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if string(after) != string(before) {
		t.Errorf("失败的事务改写了磁盘上的配置")
	}
}
