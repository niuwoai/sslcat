package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xurenlu/sslcat/internal/config"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	r.Close()
	return buf.String(), runErr
}

func newTestCLIManager(t *testing.T) (*Manager, string) {
	t.Helper()
	cfgFile := filepath.Join(t.TempDir(), "sslcat.conf")
	cfg, err := config.Load(cfgFile)
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}
	cfg.Proxy.UnmatchedBehavior = "503"
	cfg.Proxy.Rules = nil
	m := NewManager()
	m.SetConfig(cfg)
	m.SetConfigFile(cfgFile)
	m.RegisterProxyCommands()
	return m, cfgFile
}

func TestCLIProxyAddUpdateShow_AtomicPathWhitelistAndUnmatched(t *testing.T) {
	m, cfgFile := newTestCLIManager(t)

	// 1. 一次原子创建受限站点（精确 /mcp + 404）
	if err := m.Execute([]string{
		"proxy", "add",
		"--domain", "mcp.example.com",
		"--target", "127.0.0.1",
		"--port", "8080",
		"--path-prefixes", "/mcp",
		"--path-exact",
		"--unmatched-behavior", "404",
	}); err != nil {
		t.Fatalf("proxy add failed: %v", err)
	}

	// 验证磁盘持久化
	reloaded, err := config.Load(cfgFile)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if len(reloaded.Proxy.Rules) != 1 {
		t.Fatalf("expected 1 rule persisted, got %d", len(reloaded.Proxy.Rules))
	}
	rule := reloaded.Proxy.Rules[0]
	if len(rule.PathPrefixes) != 1 || rule.PathPrefixes[0] != "/mcp" || !rule.PathExact || rule.UnmatchedBehavior != "404" {
		t.Fatalf("unexpected persisted rule: %+v", rule)
	}

	// 2. 更新其他字段（省略 path-prefixes）不得清空已有路径白名单
	if err := m.Execute([]string{
		"proxy", "update",
		"--domain", "mcp.example.com",
		"--port", "9090",
	}); err != nil {
		t.Fatalf("proxy update port failed: %v", err)
	}
	if len(m.config.Proxy.Rules[0].PathPrefixes) != 1 || !m.config.Proxy.Rules[0].PathExact || m.config.Proxy.Rules[0].UnmatchedBehavior != "404" {
		t.Fatalf("omitting flags should preserve path policy, got %+v", m.config.Proxy.Rules[0])
	}

	// 3. 传入空 path-prefixes 必须报错，拒绝意外放开整站
	if err := m.Execute([]string{
		"proxy", "update",
		"--domain", "mcp.example.com",
		"--path-prefixes", " , ",
	}); err == nil {
		t.Fatal("expected blank path-prefixes to fail")
	}
	if len(m.config.Proxy.Rules[0].PathPrefixes) != 1 {
		t.Fatalf("failed update must not mutate rule, got %+v", m.config.Proxy.Rules[0].PathPrefixes)
	}

	// 4. proxy show --json 输出完整生效策略
	out, err := captureStdout(t, func() error {
		return m.Execute([]string{"proxy", "show", "--domain", "mcp.example.com", "--json"})
	})
	if err != nil {
		t.Fatalf("proxy show failed: %v", err)
	}
	var shown map[string]interface{}
	if err := json.Unmarshal([]byte(out), &shown); err != nil {
		t.Fatalf("unmarshal show output: %v\noutput=%s", err, out)
	}
	if shown["effective_unmatched_behavior"] != "404" || shown["path_match_mode"] != "exact" {
		t.Fatalf("unexpected show output: %+v", shown)
	}

	// 5. 显式清除路径白名单并恢复继承全局未匹配策略
	if err := m.Execute([]string{
		"proxy", "update",
		"--domain", "mcp.example.com",
		"--clear-path-prefixes",
		"--unmatched-behavior", "inherit",
	}); err != nil {
		t.Fatalf("proxy clear failed: %v", err)
	}
	cleared := m.config.Proxy.Rules[0]
	if len(cleared.PathPrefixes) != 0 || cleared.PathExact || cleared.UnmatchedBehavior != "" {
		t.Fatalf("expected cleared policy, got %+v", cleared)
	}
	if eff := cleared.EffectiveUnmatchedBehavior(m.config.Proxy.UnmatchedBehavior); eff != "503" {
		t.Fatalf("expected inherited global 503, got %q", eff)
	}
}

func TestCLIProxyAdd_RejectsInvalidPolicyAtomically(t *testing.T) {
	m, _ := newTestCLIManager(t)

	// path-exact 无 path-prefixes
	if err := m.Execute([]string{
		"proxy", "add",
		"--domain", "bad1.example.com",
		"--target", "127.0.0.1",
		"--port", "8080",
		"--path-exact",
	}); err == nil {
		t.Fatal("expected error for --path-exact without --path-prefixes")
	}

	// 含路径穿越/编码斜杠
	if err := m.Execute([]string{
		"proxy", "add",
		"--domain", "bad2.example.com",
		"--target", "127.0.0.1",
		"--port", "8080",
		"--path-prefixes", "/mcp%2fadmin",
	}); err == nil || !strings.Contains(err.Error(), "编码") {
		t.Fatalf("expected encoded slash validation error, got: %v", err)
	}

	if len(m.config.Proxy.Rules) != 0 {
		t.Fatalf("invalid proxy add must not leave rules behind, got %d", len(m.config.Proxy.Rules))
	}
}
